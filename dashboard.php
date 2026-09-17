<?php
// Errors are never shown to users (this app handles auth + money records),
// but they're still logged server-side so problems are debuggable — before,
// error_reporting(0) suppressed logging too, so failures vanished silently.
error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');
ob_start();
session_start();

// Require an authenticated session for both the page itself and the
// JSON action endpoints below — an unauthenticated visitor is bounced
// straight to the login screen.
if (empty($_SESSION['authenticated'])) {
    ob_end_clean();
    if (isset($_GET['action'])) {
        header('Content-Type: application/json');
        http_response_code(401);
        echo json_encode(['error' => 'Session expired. Please sign in again.']);
    } else {
        header('Location: login.php');
    }
    exit;
}

// One CSRF token per session, reused across requests. The JS side sends it
// back as an X-CSRF-Token header on every state-changing (POST) action; see
// requireCsrf() below. Read-only actions (list/get/next_dv_no) and the QR
// "quick register" GET link don't need it — that link is opened directly by
// a phone camera, which can't attach a custom header.
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/**
 * Aborts the current ?action= request with a 403 unless the caller supplied
 * the session's CSRF token via the X-CSRF-Token header.
 */
function requireCsrf(): void
{
    $sent = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'], $sent)) {
        http_response_code(403);
        echo json_encode(['error' => 'Invalid or missing security token. Please refresh the page and try again.']);
        exit;
    }
}

/** Decodes the JSON request body once, so every action doesn't repeat this. */
function jsonBody(): array
{
    return json_decode(file_get_contents('php://input'), true) ?? [];
}

// DB credentials come from environment variables so they're never committed
// to source control. The literals below are local-dev fallbacks only — in
// production, set these as real environment variables (e.g. via your web
// server config or a .env file loaded outside the webroot, never a file
// served alongside dashboard.php) and remove the fallback values.
$host    = getenv('DB_HOST') ?: '127.0.0.1';
$db      = getenv('DB_NAME') ?: 'voucher_tracking';
$user    = getenv('DB_USER') ?: 'root';
$pass    = getenv('DB_PASS') ?: '';
$charset = 'utf8mb4';

$dsn = "mysql:host=$host;dbname=$db;charset=$charset";
$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,
];

try {
    $pdo = new PDO($dsn, $user, $pass, $options);
} catch (\PDOException $e) {
    ob_end_clean();
    error_log('DB connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Database connection failed. Please contact the system administrator.');
}

// Quick-registration via QR: the Create DV form shows a live QR code beside
// the "DISBURSEMENT VOUCHER" title, encoding whatever's already typed in
// (DV No., Payee, Particulars, Gross/Less Tax/Net). Scanning it — with a
// phone's plain camera app, not just the in-app scanner — just opens this
// URL, so registration has to happen on a normal page load rather than the
// JSON ?action= endpoints below. The Date is deliberately NOT taken from the
// form: it's stamped as NOW(), the actual moment of registration, so the DV
// reflects when it was really logged into the system. Received/Released and
// their remarks are intentionally left unset — same as any new voucher, it
// starts life as "Pending" and moves through those stages via the normal
// Actions buttons once it appears in the table.
if (isset($_GET['register']) && $_GET['register'] === '1') {
    ob_end_clean();
    $dvNo = trim($_GET['dv_no'] ?? '');
    $payee = trim($_GET['payee'] ?? '');
    $particulars = trim($_GET['particulars'] ?? '');
    $gross = (float)($_GET['gross_amount'] ?? 0);
    $lessTax = (float)($_GET['less_tax'] ?? 0);
    $net = isset($_GET['net_amount']) && $_GET['net_amount'] !== ''
        ? (float)$_GET['net_amount']
        : ($gross - $lessTax);

    try {
        $stmt = $pdo->prepare("
            INSERT INTO vouchers (dv_no, payee, particulars, gross_amount, less_tax, net_amount, created_by, date)
            VALUES (:dv_no, :payee, :particulars, :gross_amount, :less_tax, :net_amount, :created_by, NOW())
        ");
        $stmt->execute([
            ':dv_no' => $dvNo,
            ':payee' => $payee,
            ':particulars' => $particulars,
            ':gross_amount' => $gross,
            ':less_tax' => $lessTax,
            ':net_amount' => $net,
            ':created_by' => $_SESSION['full_name'] ?? 'Clerk',
        ]);
        $registeredRef = $dvNo !== '' ? $dvNo : $pdo->lastInsertId();
        header('Location: dashboard.php?registered=' . urlencode($registeredRef));
    } catch (\PDOException $e) {
        // Most likely a duplicate DV No. (unique constraint) if this QR gets scanned twice.
        header('Location: dashboard.php?register_error=' . urlencode('Could not register this voucher — it may already exist.'));
    }
    exit;
}

if (isset($_GET['action'])) {
    ob_end_clean();
    header('Content-Type: application/json');
    $action = $_GET['action'];

    $stateChangingActions = ['create', 'delete', 'mark_received', 'mark_released', 'mark_check_received', 'mark_check_released'];
    if (in_array($action, $stateChangingActions, true)) {
        requireCsrf();
    }

    try {
        if ($action === 'list') {
            $search = $_GET['search'] ?? '';
            $year = $_GET['year'] ?? '';
            $month = $_GET['month'] ?? '';

            $where = [];
            $params = [];

            if ($search) {
                $where[] = "(dv_no LIKE ? OR payee LIKE ? OR particulars LIKE ?)";
                $sp = '%' . $search . '%';
                array_push($params, $sp, $sp, $sp);
            }

            if ($year !== '' && ctype_digit((string)$year)) {
                $where[] = "YEAR(date) = ?";
                $params[] = (int)$year;
            }

            if ($month !== '' && ctype_digit((string)$month) && (int)$month >= 1 && (int)$month <= 12) {
                $where[] = "MONTH(date) = ?";
                $params[] = (int)$month;
            }

            $sql = "SELECT * FROM vouchers";
            if ($where) {
                $sql .= " WHERE " . implode(" AND ", $where);
            }
            $sql .= " ORDER BY created_at DESC";

            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            echo json_encode($stmt->fetchAll());
            exit;
        }

        if ($action === 'create') {
            $data = jsonBody();
            $stmt = $pdo->prepare("
                INSERT INTO vouchers (dv_no, payee, particulars, gross_amount, less_tax, net_amount, created_by,
                    fund_cluster, date, mode_of_payment, others_specify, tin_employee_no, ors_burs_no,
                    address, responsibility_center, mfo_pap, amount_in_words,
                    certified_by_name, certified_by_designation, certified_by_date,
                    accounting_account_title, accounting_uacs_code, accounting_debit, accounting_credit,
                    section_c_name, section_c_position, section_c_date,
                    approved_by_name, approved_by_position, approved_by_date,
                    check_ada_no, bank_name_account, receipt_signature_name, receipt_date, official_receipt_no, jev_no,
                    received_at, received_remarks, released_at, released_remarks,
                    check_received_at, check_released_at)
                VALUES (:dv_no, :payee, :particulars, :gross_amount, :less_tax, :net_amount, :created_by,
                    :fund_cluster, :date, :mode_of_payment, :others_specify, :tin_employee_no, :ors_burs_no,
                    :address, :responsibility_center, :mfo_pap, :amount_in_words,
                    :certified_by_name, :certified_by_designation, :certified_by_date,
                    :accounting_account_title, :accounting_uacs_code, :accounting_debit, :accounting_credit,
                    :section_c_name, :section_c_position, :section_c_date,
                    :approved_by_name, :approved_by_position, :approved_by_date,
                    :check_ada_no, :bank_name_account, :receipt_signature_name, :receipt_date, :official_receipt_no, :jev_no,
                    :received_at, :received_remarks, :released_at, :released_remarks,
                    :check_received_at, :check_released_at)
            ");
            $stmt->execute([
                ':dv_no' => $data['dv_no'] ?? '',
                ':payee' => $data['payee'] ?? '',
                ':particulars' => $data['particulars'] ?? '',
                ':gross_amount' => (float)($data['gross_amount'] ?? 0),
                ':less_tax' => (float)($data['less_tax'] ?? 0),
                ':net_amount' => (float)($data['net_amount'] ?? 0),
                ':created_by' => $data['created_by'] ?? 'Clerk',
                ':fund_cluster' => $data['fund_cluster'] ?? '',
                ':date' => $data['date'] ?? null,
                ':mode_of_payment' => $data['mode_of_payment'] ?? '',
                ':others_specify' => $data['others_specify'] ?? '',
                ':tin_employee_no' => $data['tin_employee_no'] ?? '',
                ':ors_burs_no' => $data['ors_burs_no'] ?? '',
                ':address' => $data['address'] ?? '',
                ':responsibility_center' => $data['responsibility_center'] ?? '',
                ':mfo_pap' => $data['mfo_pap'] ?? '',
                ':amount_in_words' => $data['amount_in_words'] ?? '',
                ':certified_by_name' => $data['certified_by_name'] ?? '',
                ':certified_by_designation' => $data['certified_by_designation'] ?? '',
                ':certified_by_date' => $data['certified_by_date'] ?? null,
                ':accounting_account_title' => $data['accounting_account_title'] ?? '',
                ':accounting_uacs_code' => $data['accounting_uacs_code'] ?? '',
                ':accounting_debit' => (float)($data['accounting_debit'] ?? 0),
                ':accounting_credit' => (float)($data['accounting_credit'] ?? 0),
                ':section_c_name' => $data['section_c_name'] ?? '',
                ':section_c_position' => $data['section_c_position'] ?? '',
                ':section_c_date' => $data['section_c_date'] ?? null,
                ':approved_by_name' => $data['approved_by_name'] ?? '',
                ':approved_by_position' => $data['approved_by_position'] ?? '',
                ':approved_by_date' => $data['approved_by_date'] ?? null,
                ':check_ada_no' => $data['check_ada_no'] ?? '',
                ':bank_name_account' => $data['bank_name_account'] ?? '',
                ':receipt_signature_name' => $data['receipt_signature_name'] ?? '',
                ':receipt_date' => $data['receipt_date'] ?? null,
                ':official_receipt_no' => $data['official_receipt_no'] ?? '',
                ':jev_no' => $data['jev_no'] ?? '',
                ':received_at' => $data['received_at'] ?: null,
                ':received_remarks' => $data['received_remarks'] ?? '',
                ':released_at' => $data['released_at'] ?: null,
                ':released_remarks' => $data['released_remarks'] ?? '',
                ':check_received_at' => $data['check_received_at'] ?: null,
                ':check_released_at' => $data['check_released_at'] ?: null
            ]);
            echo json_encode(['success' => true, 'id' => $pdo->lastInsertId()]);
            exit;
        }

        if ($action === 'get') {
            // Prefer looking up by primary key (id) so vouchers without a DV No.
            // can still be found/viewed reliably. Falls back to dv_no for QR scans.
            $id = $_GET['id'] ?? '';
            $dv = $_GET['dv'] ?? '';
            if ($id !== '') {
                $stmt = $pdo->prepare("SELECT * FROM vouchers WHERE id = ?");
                $stmt->execute([$id]);
            } else {
                $stmt = $pdo->prepare("SELECT * FROM vouchers WHERE dv_no = ?");
                $stmt->execute([$dv]);
            }
            $row = $stmt->fetch();
            echo json_encode($row ?: ['error' => 'Voucher not found']);
            exit;
        }

        if ($action === 'delete') {
            // Delete is restricted to Admins server-side — hiding the button
            // for Users is a UX nicety, not the actual access control.
            if (($_SESSION['role'] ?? 'user') !== 'admin') {
                http_response_code(403);
                echo json_encode(['error' => 'Only Admin accounts can delete vouchers.']);
                exit;
            }

            // Delete by primary key (id) so vouchers with no DV No. (or a DV No.
            // shared/blank across rows) can be deleted individually and safely.
            $data = jsonBody();
            $id = $data['id'] ?? null;
            $dv_no = $data['dv_no'] ?? '';

            if ($id) {
                $stmt = $pdo->prepare("DELETE FROM vouchers WHERE id = ?");
                $stmt->execute([$id]);
            } elseif (!empty($dv_no)) {
                $stmt = $pdo->prepare("DELETE FROM vouchers WHERE dv_no = ?");
                $stmt->execute([$dv_no]);
            } else {
                echo json_encode(['error' => 'Voucher ID is required']);
                exit;
            }

            if ($stmt->rowCount() > 0) {
                echo json_encode(['success' => true, 'message' => 'Voucher deleted successfully']);
            } else {
                echo json_encode(['error' => 'Voucher not found or already deleted']);
            }
            exit;
        }

        if ($action === 'mark_received') {
            $data = jsonBody();
            $id = $data['id'] ?? null;
            if (!$id) { echo json_encode(['error' => 'Voucher ID is required']); exit; }
            $stmt = $pdo->prepare("UPDATE vouchers SET received_at = NOW(), received_remarks = ? WHERE id = ?");
            $stmt->execute([trim($data['remarks'] ?? ''), $id]);
            echo json_encode(['success' => true]);
            exit;
        }

        if ($action === 'mark_released') {
            $data = jsonBody();
            $id = $data['id'] ?? null;
            if (!$id) { echo json_encode(['error' => 'Voucher ID is required']); exit; }
            $stmt = $pdo->prepare("UPDATE vouchers SET released_at = NOW(), released_remarks = ? WHERE id = ?");
            $stmt->execute([trim($data['remarks'] ?? ''), $id]);
            echo json_encode(['success' => true]);
            exit;
        }

        if ($action === 'mark_check_received') {
            $data = jsonBody();
            $id = $data['id'] ?? null;
            if (!$id) { echo json_encode(['error' => 'Voucher ID is required']); exit; }
            $stmt = $pdo->prepare("UPDATE vouchers SET check_received_at = NOW() WHERE id = ?");
            $stmt->execute([$id]);
            echo json_encode(['success' => true]);
            exit;
        }

        if ($action === 'mark_check_released') {
            $data = jsonBody();
            $id = $data['id'] ?? null;
            if (!$id) { echo json_encode(['error' => 'Voucher ID is required']); exit; }
            $stmt = $pdo->prepare("UPDATE vouchers SET check_released_at = NOW() WHERE id = ?");
            $stmt->execute([$id]);
            echo json_encode(['success' => true]);
            exit;
        }

        if ($action === 'next_dv_no') {
            // Pick up right after whatever DV No. was actually typed in last,
            // rather than a plain row count (which drifts once vouchers are
            // deleted or DV numbers aren't entered in strict order).
            $last = $pdo->query("SELECT dv_no FROM vouchers WHERE dv_no IS NOT NULL AND dv_no != '' ORDER BY id DESC LIMIT 1")->fetchColumn();

            $next = '0001';
            if ($last && preg_match('/^(.*?)(\d+)$/', $last, $m)) {
                $prefix = $m[1];
                $digits = $m[2];
                $width = strlen($digits);
                $incremented = (string)((int)$digits + 1);
                // Keep the same zero-padded width as before (e.g. "1251" -> "1252",
                // "0045" -> "0046"), only widening it if the increment overflows it.
                $next = $prefix . str_pad($incremented, $width, '0', STR_PAD_LEFT);
            }

            echo json_encode(['dv_no' => $next]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['error' => 'Unknown action.']);
        exit;
    } catch (Exception $e) {
        // Log the real error for the admin/devs; never hand back internals
        // like table/column names or query fragments to the browser.
        error_log('Voucher action "' . $action . '" failed: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['error' => 'Server error. Please try again or contact the system administrator.']);
        exit;
    }
}

ob_end_flush();

$initialStats = [
    'total' => $pdo->query("SELECT COUNT(*) FROM vouchers")->fetchColumn(),
    'awaiting_receiving' => $pdo->query("SELECT COUNT(*) FROM vouchers WHERE received_at IS NOT NULL")->fetchColumn(),
    'awaiting_releasing' => $pdo->query("SELECT COUNT(*) FROM vouchers WHERE released_at IS NOT NULL")->fetchColumn(),
    // Issuance of Check stage — mirrors the Received / Released
    // pattern above, but tracks the check itself after the voucher is released.
    // Requires two extra columns on `vouchers`: check_received_at, check_released_at
    //   ALTER TABLE vouchers ADD COLUMN check_received_at DATETIME NULL, ADD COLUMN check_released_at DATETIME NULL;
    // The simplified "New Voucher" fill-up form also stores remarks for the
    // Receiving and Processing steps. Requires:
    //   ALTER TABLE vouchers ADD COLUMN received_remarks VARCHAR(255) NULL, ADD COLUMN released_remarks VARCHAR(255) NULL;
    'awaiting_check_receiving' => $pdo->query("SELECT COUNT(*) FROM vouchers WHERE released_at IS NOT NULL AND check_received_at IS NULL")->fetchColumn(),
    'awaiting_check_releasing' => $pdo->query("SELECT COUNT(*) FROM vouchers WHERE check_received_at IS NOT NULL AND check_released_at IS NULL")->fetchColumn(),
    'completed' => $pdo->query("SELECT COUNT(*) FROM vouchers WHERE released_at IS NOT NULL")->fetchColumn(),
];

// Official PhilFIDA / Bagong Pilipinas letterhead logos, embedded as base64
// so the DV template renders identically without needing separate asset files.
$philfidaLogo = 'data:image/png;base64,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';
$bagongLogo = 'data:image/png;base64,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';
$philfidaHeaderLogo = 'data:image/png;base64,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w2Fp27ateL1e2bNnjziOI4sWLRJArrvuuhMCdOvWrVK7du1jdFZAbr/9dhERefnllwWQKVOmiG3bEgqFjlETotvT0tKOUQOSkpLENE254YYbBJAvv/zymP1nZWVJ165dZdGiRSIi8sknnzj33Xefk5OTU1ZpnSEi/jJseko3/d8GZ8Qqr2Pb9lMRHS709ttvS3p6ugBy8cUXi4hI1MBp2bKl9OrVSwBp1qyZXHLJJTGRLCJSXFws6enpUq1aNQkGg8footG/2dnZMmLECBk0aJDcfPPN8sMPP8S279mzR9544w0pLCyMvRd92bYtVapUkYyMDNm9e7csXbpURowYIU2aNBGfzyf79++X9u3bi2EYkp2dHVND6tevL2PGjImBfc+ePZKUlCSAZGRkyPjx4x0RCUVAOk5ETivDpqdE/v8iOLvbtr3WNM1QhGnsKAOmpqbKzJkzjwFWy5YtJSkpSQ4dOiQTJ06UzMzMGIPVqlVL8vLyRERk4MCBAsihQ4di7FnGwDqRMz+2j19b0e1r1qz5D730+eefF0A2bNgg55xzjni9XikqKhIRkRdffFGqVKkigJx33nkiInLRRRcJILfccovUqlVLABk1alRMP7Vt2xGRRSJS/xST/s9b6d7I3+YiEjjOOpeioiJp3ry5JCYmyvr162XKlClSv359+fLLL2XKlCkCyAMPPBBjy2effVZSU1MFkFmzZomIyP79+2X58uW/CTbTNMWyrNjfqMob3fZ7gLVtW0zTFNM0Zfny5TJkyBApLi6WN998UwB55JFHYoz51FNPxY572bJlscBA1DebmpoqFSpUkEDA9fVHXiIia48PUpxC0f+AlR5xdr8vInLw4MHQhRdeKI8++mjs5keNn8TExBibzpgxQ0REMjIyJCMjQ3JycmKf37Fjh3z66adSUlIif3rFAPn7wPw1FhYRKSkpkR49egggFSpUkBo1agggTZo0kby8PGnWrFlMPZk+fbrMmzdP4uLipFatWiIict1118mQIUNERKK+13N/6zqeWn8jOEUkRUReCYVCywKBQJGIOGPGjImJ6cGDB8ec51Ex3bt379h7hw8flocfflgA+eKLL8RxnJieeTxD2rb1x8EZLor83/5D2LZtWyzLirFuOByWN998Uzp06CCNGzeW22+/XYqKimTEiBECSLdu3Y4x0AD57rvvJBpwaN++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';
$daPhilfidaLogo = 'data:image/png;base64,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';
$socotecLogo = 'data:image/png;base64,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';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PhilFIDA RO8 - DV Tracking System</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://unpkg.com/html5-qrcode@2.3.8/html5-qrcode.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/qrcodejs@1.0.0/qrcode.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&family=Poppins:wght@400;500;600;700;800&family=Tinos:ital,wght@0,400;0,700;1,400;1,700&display=swap" rel="stylesheet">
<style>
/* ============================================================
   Design tokens — "fiber & field" palette drawn from the PhilFIDA
   seal: a deep abaca-leaf green, a raw-fiber gold, and a soft sage
   backdrop for an official, government-portal feel.
   ============================================================ */
:root {
    --primary: #0f6b4a;
    --primary-dark: #0a4d36;
    --primary-light: #1d9467;
    --gold: #b7791f;
    --gold-light: #d9a441;
    --accent-soft: #e7f5ed;
    --success: #16a34a;
    --warning: #b7791f;
    --danger: #dc2626;
    --info: #0284c7;
    --violet: #7c3aed;

    --ink-900: #16211c;
    --ink-700: #3d4a43;
    --ink-500: #6b7a72;
    --ink-400: #99a6a0;

    --surface: #ffffff;
    --surface-muted: #f3f8f4;
    --paper: #e7f0e9;
    --border: #dfe9e2;
    --border-soft: #eaf1ec;

    --radius-lg: 18px;
    --radius-md: 12px;
    --radius-sm: 9px;
    /* Soft, diffused shadows — low opacity, larger spread — read as calm
       elevation rather than hard drop-shadows, easier on the eyes. */
    --shadow-sm: 0 1px 2px rgba(22, 33, 28, 0.04), 0 1px 1px rgba(22, 33, 28, 0.03);
    --shadow-md: 0 10px 28px rgba(22, 33, 28, 0.07), 0 2px 8px rgba(22, 33, 28, 0.04);
    --shadow-lg: 0 22px 55px rgba(22, 33, 28, 0.14), 0 6px 16px rgba(22, 33, 28, 0.06);
}

* {
    font-family: 'Inter', sans-serif;
}

html {
    scroll-behavior: smooth;
}

body {
    font-family: 'Inter', sans-serif;
    background: #eef5f0;
    color: var(--ink-700);
    min-height: 100vh;
    line-height: 1.6;
    letter-spacing: 0.1px;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
    text-rendering: optimizeLegibility;
    position: relative;
}

body::before {
    content: '';
    position: fixed;
    inset: 0;
    background:
        radial-gradient(900px 500px at 5% -5%, rgba(29, 148, 103, 0.12), transparent 55%),
        radial-gradient(700px 400px at 95% 5%, rgba(183, 121, 31, 0.08), transparent 50%),
        linear-gradient(180deg, #dfeee3 0%, #eaf3ec 22%, #f2f6f1 55%, #f6f7f3 100%);
    background-attachment: fixed;
    z-index: -1;
    pointer-events: none;
}

::selection {
    background: var(--primary-light);
    color: #fff;
}

.font-poppins {
    font-family: 'Poppins', sans-serif;
}

/* Header — solid official banner, like a government portal masthead */
.glass {
    background: linear-gradient(135deg, var(--primary-dark) 0%, var(--primary) 55%, var(--primary-light) 100%);
    border-bottom: 3px solid var(--gold);
    position: relative;
    box-shadow: 0 4px 24px rgba(10, 77, 54, 0.2);
    backdrop-filter: blur(12px);
}

.glass::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 3px;
    background: linear-gradient(90deg, var(--gold) 0%, var(--gold-light) 50%, var(--gold) 100%);
}

.header-user-chip {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 14px 8px 8px;
    border-radius: 999px;
    background: rgba(255,255,255,0.1);
    border: 1px solid rgba(255,255,255,0.18);
    backdrop-filter: blur(8px);
}

.header-avatar {
    width: 38px; height: 38px;
    border-radius: 50%;
    background: linear-gradient(135deg, var(--gold), var(--gold-light));
    display: flex; align-items: center; justify-content: center;
    font-size: 14px; font-weight: 700; color: white;
    box-shadow: 0 2px 8px rgba(0,0,0,0.15);
}

.header-logout {
    width: 38px; height: 38px;
    border-radius: 50%;
    display: flex; align-items: center; justify-content: center;
    background: rgba(255,255,255,0.1);
    border: 1px solid rgba(255,255,255,0.15);
    color: white;
    transition: background 0.18s, transform 0.18s;
    text-decoration: none;
}
.header-logout:hover { background: rgba(255,255,255,0.22); transform: scale(1.05); }

/* Dashboard hero */
.dashboard-hero {
    background: var(--surface);
    border-radius: var(--radius-lg);
    padding: 28px 32px;
    margin-bottom: 28px;
    border: 1px solid var(--border);
    box-shadow: var(--shadow-sm);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 20px;
    position: relative;
    overflow: hidden;
}

.dashboard-hero::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 4px;
    background: linear-gradient(90deg, var(--primary), var(--gold-light), var(--primary-light));
}

.hero-greeting {
    font-family: 'Poppins', sans-serif;
    font-size: 1.5rem;
    font-weight: 700;
    color: var(--ink-900);
    letter-spacing: -0.3px;
    margin-bottom: 4px;
}

.hero-sub {
    font-size: 14px;
    color: var(--ink-500);
}

.hero-date {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-top: 10px;
    font-size: 12.5px;
    font-weight: 600;
    color: var(--primary-dark);
    background: var(--accent-soft);
    padding: 5px 12px;
    border-radius: 999px;
}

.hero-actions { display: flex; flex-wrap: wrap; gap: 10px; }

/* Toolbar card */
.toolbar-card {
    background: var(--surface);
    border-radius: var(--radius-lg);
    padding: 20px 24px;
    margin-bottom: 24px;
    border: 1px solid var(--border);
    box-shadow: var(--shadow-sm);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 16px;
}

.toolbar-filters {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-left: auto;
}

.filter-select {
    min-width: 130px;
    padding: 10px 14px !important;
    font-size: 13.5px !important;
}

/* Stat Cards */
.stat-card {
    background: var(--surface);
    border-radius: var(--radius-lg);
    padding: 22px 24px;
    box-shadow: var(--shadow-sm);
    transition: transform 0.25s cubic-bezier(.2,.7,.3,1), box-shadow 0.25s ease, border-color 0.25s ease;
    position: relative;
    overflow: hidden;
    border: 1px solid var(--border);
    cursor: pointer;
    user-select: none;
}

.stat-card::before {
    content: '';
    position: absolute;
    top: 0; left: 0; right: 0;
    height: 3px;
    background: var(--stat-accent, var(--primary));
    opacity: 0.7;
    transition: opacity 0.25s;
}

.stat-card::after {
    content: '';
    position: absolute;
    inset: 0;
    border-radius: inherit;
    padding: 1px;
    opacity: 0;
    transition: opacity 0.25s ease;
    background: linear-gradient(135deg, var(--primary-light), var(--gold-light));
    -webkit-mask: linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
    -webkit-mask-composite: xor;
    mask-composite: exclude;
    pointer-events: none;
}

.stat-card:hover {
    transform: translateY(-4px);
    box-shadow: var(--shadow-md);
    border-color: transparent;
}

.stat-card:active {
    transform: translateY(-1px) scale(0.99);
}

.stat-card:hover::before { opacity: 1; }
.stat-card:hover::after { opacity: 1; }

/* Active/selected stat card — click a card to filter the table by that status */
.stat-card.is-active {
    transform: translateY(-4px);
    box-shadow: var(--shadow-md);
    border-color: transparent;
    background: linear-gradient(180deg, var(--surface) 0%, var(--surface-muted) 100%);
    outline: 2px solid var(--stat-accent, var(--primary));
    outline-offset: -1px;
}
.stat-card.is-active::before { opacity: 1; height: 4px; }
.stat-card.is-active::after { opacity: 1; }
.stat-card.is-active .stat-icon { transform: scale(1.08) rotate(-4deg); }
.stat-card .stat-check {
    position: absolute;
    top: 14px; right: 14px;
    width: 20px; height: 20px;
    border-radius: 50%;
    background: var(--stat-accent, var(--primary));
    color: #fff;
    display: flex; align-items: center; justify-content: center;
    font-size: 10px;
    opacity: 0;
    transform: scale(0.5);
    transition: opacity 0.2s ease, transform 0.2s cubic-bezier(.2,.7,.3,1);
}
.stat-card.is-active .stat-check { opacity: 1; transform: scale(1); }

.stat-card[data-stat="total"] { --stat-accent: var(--primary); }
.stat-card[data-stat="receiving"] { --stat-accent: #b45309; }
.stat-card[data-stat="releasing"] { --stat-accent: #0369a1; }
.stat-card[data-stat="check"] { --stat-accent: #6d28d9; }
.stat-card[data-stat="completed"] { --stat-accent: #15803d; }

.stat-icon {
    width: 44px;
    height: 44px;
    border-radius: 12px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 17px;
    margin-bottom: 16px;
    transition: transform 0.25s cubic-bezier(.2,.7,.3,1);
}

.stat-card:hover .stat-icon {
    transform: scale(1.08) rotate(-4deg);
}

.stat-icon.total {
    background: linear-gradient(135deg, var(--accent-soft), #d5ede0);
    color: var(--primary-dark);
}

.stat-icon.receiving {
    background: linear-gradient(135deg, #fef3e2, #fbe4bd);
    color: #92600f;
}

.stat-icon.releasing {
    background: linear-gradient(135deg, #e0f2fe, #cbe8fb);
    color: #0369a1;
}

.stat-icon.completed {
    background: linear-gradient(135deg, #dcfce7, #c3f3d3);
    color: #15803d;
}

/* Buttons */
.btn {
    padding: 10px 22px;
    border-radius: 999px;
    font-weight: 600;
    font-size: 14px;
    transition: transform 0.22s cubic-bezier(.2,.7,.3,1), box-shadow 0.22s ease, filter 0.22s ease;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    border: 1px solid transparent;
    position: relative;
    overflow: hidden;
    isolation: isolate;
}

/* Diagonal shine that sweeps across the button on hover — pure CSS, no JS. */
.btn::before {
    content: '';
    position: absolute;
    top: 0; left: -60%;
    width: 40%; height: 100%;
    background: linear-gradient(115deg, transparent, rgba(255,255,255,0.35), transparent);
    transform: skewX(-20deg);
    transition: left 0.55s cubic-bezier(.2,.7,.3,1);
    pointer-events: none;
    z-index: 1;
}

.btn:hover::before {
    left: 130%;
}

.btn:hover {
    transform: translateY(-2px);
    box-shadow: var(--shadow-md);
    filter: brightness(1.03);
}

.btn:active {
    transform: translateY(0) scale(0.97);
    box-shadow: none;
    transition: transform 0.12s ease;
}

.btn-primary {
    background: linear-gradient(135deg, var(--primary), var(--primary-dark));
    color: white;
}

.btn-success {
    background: linear-gradient(135deg, #22c55e, var(--success));
    color: white;
}

.btn-danger {
    background: linear-gradient(135deg, #ef4444, var(--danger));
    color: white;
}

/* Table */
.table-container {
    background: var(--surface);
    border-radius: var(--radius-lg);
    overflow: hidden;
    box-shadow: var(--shadow-sm);
    border: 1px solid var(--border);
}

.table-header {
    background: linear-gradient(180deg, var(--surface) 0%, var(--surface-muted) 100%);
    color: var(--ink-900);
    padding: 20px 28px;
    border-bottom: 1px solid var(--border);
}

.table-row {
    transition: background-color 0.15s ease;
    font-size: 10px;
}

#recordsTable thead th {
    font-size: 9px;
}

.table-row:hover {
    background: var(--accent-soft);
}

.table-row td:first-child { position: relative; }

.table-row:hover td:first-child::before {
    content: '';
    position: absolute;
    left: 0; top: 0; bottom: 0;
    width: 3px;
    background: linear-gradient(180deg, var(--primary), var(--gold));
    border-radius: 0 2px 2px 0;
}

/* Sortable table columns */
#recordsTable thead th.sortable {
    cursor: pointer;
    user-select: none;
    transition: color 0.15s ease;
}
#recordsTable thead th.sortable:hover {
    color: var(--primary-dark);
}
#recordsTable thead th.sortable .sort-icon {
    display: inline-block;
    margin-left: 4px;
    font-size: 9px;
    opacity: 0.35;
    transition: opacity 0.15s ease, transform 0.15s ease;
}
#recordsTable thead th.sortable:hover .sort-icon { opacity: 0.7; }
#recordsTable thead th.sortable.sort-asc .sort-icon,
#recordsTable thead th.sortable.sort-desc .sort-icon {
    opacity: 1;
    color: var(--primary);
}
#recordsTable thead th.sortable.sort-desc .sort-icon { transform: rotate(180deg); }

/* Active filter chip shown under the table header when a stat card is selected */
.filter-chip {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 5px 8px 5px 14px;
    border-radius: 999px;
    background: var(--accent-soft);
    color: var(--primary-dark);
    font-size: 12.5px;
    font-weight: 600;
    animation: chipIn 0.2s cubic-bezier(.2,.7,.3,1);
}
.filter-chip button {
    width: 18px; height: 18px;
    border-radius: 50%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: rgba(15, 107, 74, 0.12);
    transition: background 0.15s ease, transform 0.15s ease;
}
.filter-chip button:hover { background: rgba(15, 107, 74, 0.22); transform: rotate(90deg); }
@keyframes chipIn { from { opacity: 0; transform: scale(0.9); } to { opacity: 1; transform: scale(1); } }

/* Skeleton loading rows — shown while the first fetch is in flight */
.skeleton-bar {
    height: 12px;
    border-radius: 6px;
    background: linear-gradient(90deg, var(--border-soft) 25%, var(--surface-muted) 50%, var(--border-soft) 75%);
    background-size: 200% 100%;
    animation: skeletonShine 1.4s ease-in-out infinite;
}
@keyframes skeletonShine {
    0% { background-position: 200% 0; }
    100% { background-position: -200% 0; }
}

/* Floating scroll-to-top button */
.scroll-top-btn {
    position: fixed;
    right: 24px;
    bottom: 24px;
    width: 46px; height: 46px;
    border-radius: 50%;
    background: linear-gradient(135deg, var(--primary), var(--primary-dark));
    color: #fff;
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: var(--shadow-md);
    border: 2px solid rgba(255,255,255,0.4);
    opacity: 0;
    pointer-events: none;
    transform: translateY(12px) scale(0.9);
    transition: opacity 0.25s ease, transform 0.25s cubic-bezier(.2,.7,.3,1);
    z-index: 30;
}
.scroll-top-btn.visible {
    opacity: 1;
    pointer-events: auto;
    transform: translateY(0) scale(1);
}
.scroll-top-btn:hover { transform: translateY(-3px) scale(1.05); }

.action-btn {
    width: 34px; height: 34px;
    border-radius: 10px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid transparent;
    transition: transform 0.2s cubic-bezier(.34,1.56,.64,1), box-shadow 0.2s ease, background 0.2s ease, color 0.2s ease;
    background: var(--surface-muted);
    color: var(--ink-500);
}
.action-btn:hover:not(:disabled) {
    transform: translateY(-2px) scale(1.08);
    box-shadow: var(--shadow-sm);
}
.action-btn:active:not(:disabled) {
    transform: translateY(0) scale(0.94);
    transition: transform 0.1s ease;
}
.action-btn.is-done { opacity: 0.45; cursor: default; }
.action-btn.is-disabled { opacity: 0.3; cursor: not-allowed; }

.action-group {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 4px;
    border-radius: 12px;
    background: var(--surface-muted);
    border: 1px solid var(--border-soft);
}

/* Status Pills */
.status-pill {
    padding: 6px 15px;
    border-radius: 20px;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.2px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
}

.status-pill i { font-size: 10px; }

.status-pending {
    background: #fef3e2;
    color: #92400e;
}

.status-received {
    background: #e0f2fe;
    color: #1e40af;
}

.status-completed {
    background: #dcfce7;
    color: #065f46;
}

/* Modal */
.modal-overlay {
    background: rgba(15, 23, 42, 0.5);
    backdrop-filter: blur(6px);
}

.modal-content {
    background: white;
    border-radius: 20px;
    box-shadow: 0 24px 70px rgba(15, 23, 42, 0.3);
    animation: modalSlideIn 0.25s cubic-bezier(.2,.8,.3,1);
}

@keyframes modalSlideIn {
    from {
        opacity: 0;
        transform: translateY(-16px) scale(0.97);
    }
    to {
        opacity: 1;
        transform: translateY(0) scale(1);
    }
}

/* Create DV form — styled to mirror the printed Disbursement Voucher exactly:
   bordered boxes with a small caption label, and borderless inputs inside
   so it reads like the paper form rather than a generic web form. */
.dv-paper {
    font-family: 'Times New Roman', 'Tinos', Times, serif;
    color: #000;
    background: white;
}

/* A4 page frame for the on-screen Create DV form: sizes the visible sheet
   to match one A4 page (210mm wide, at least 297mm tall) so it reads as a
   physical page while being filled in. Unlike the PDF/print output (built
   separately in buildDVHtml()/#pdfContent, which stays pixel-exact to the
   official template), this editable copy is allowed to grow taller than
   one page — see the tr/td rules below — so real typed text always has
   room and never gets clipped or overlaps into a neighboring row. */
.dv-a4-frame {
    width: 210mm;
    min-height: 297mm;
    margin: 0 auto;
    background: #fff;
    border: 1px solid #ccc;
    box-shadow: 0 2px 10px rgba(0,0,0,0.08);
    overflow: visible;
    position: relative;
}
.dv-a4-frame .dv-paper {
    width: 210mm;
    box-sizing: border-box;
    transform-origin: top left;
}

/* The Create DV table is a direct copy of the original spreadsheet's row
   heights, many only a few pixels tall — fine for a flat printout, but too
   tight for a *live* editable field: a browser won't shrink real typed
   text to fit an 8px row, so it bled up/down into the neighboring row.
   Let any row that actually holds an input/textarea grow to whatever
   height its text needs; purely decorative/spacer rows (with no field)
   are left at their original tight height. Scoped to #dvPaperSheet only —
   the separate PDF/print table is untouched and stays pixel-exact. */
#dvPaperSheet table.dv-grid tr:has(.dv-cell-input) {
    height: auto !important;
}
#dvPaperSheet table.dv-grid td:has(.dv-cell-input) {
    height: auto !important;
    padding: 3px 4px !important;
}
#dvPaperSheet .dv-cell-input {
    height: auto !important;
    min-height: 1.5em;
    line-height: 1.35;
    padding: 2px 0 !important;
}
#dvPaperSheet .dv-cell-textarea {
    height: auto !important;
    line-height: 1.35;
}

.dv-input {
    width: 100%;
    border: none;
    outline: none;
    background: transparent;
    font-family: 'Times New Roman', 'Tinos', Times, serif;
    font-size: 10pt;
    padding: 0;
    color: #000;
}

.dv-input:focus {
    background: #fffbea;
}

textarea.dv-input {
    resize: vertical;
    min-height: 54px;
}

/* Exact-grid replica of the official DV template (Create DV form + PDF/print
   output). Every td below carries its real column width/row height/border
   weight/font copied from the source .xlsx, so the on-screen and printed
   voucher match the official form cell-for-cell, not just approximately. */
.dv-grid td { vertical-align: middle; }
.dv-cell-input {
    width: 100%;
    height: 100%;
    border: none;
    outline: none;
    background: transparent;
    font-family: 'Times New Roman', 'Tinos', Times, serif;
    font-size: inherit;
    padding: 0;
    color: #000;
}
.dv-cell-input:focus { background: #fffbea; }
.dv-cell-textarea { resize: none; width: 100%; height: 100%; line-height: 1.3; }
.dv-inline-input { width: 120px; display: inline-block; border-bottom: 1px solid #000; }

/* Input Fields */
.input-field {
    width: 100%;
    padding: 11px 16px;
    border: 1.5px solid var(--border);
    border-radius: var(--radius-md);
    font-size: 14px;
    transition: all 0.18s ease;
    background: var(--surface-muted);
    color: var(--ink-900);
}

.input-field:focus {
    outline: none;
    border-color: var(--primary);
    background: white;
    box-shadow: 0 0 0 4px rgba(15, 107, 74, 0.12);
}

/* Search Bar */
.search-container {
    position: relative;
}

.search-input {
    padding-left: 48px;
    padding-right: 48px;
}

.search-icon {
    position: absolute;
    left: 16px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--ink-400);
}

.clear-icon {
    position: absolute;
    right: 16px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--ink-400);
    cursor: pointer;
    transition: color 0.2s;
}

.clear-icon:hover {
    color: var(--danger);
}

/* Animations */
.fade-in {
    animation: fadeIn 0.5s cubic-bezier(.2,.7,.3,1) both;
}

@keyframes fadeIn {
    from {
        opacity: 0;
        transform: translateY(10px);
    }
    to {
        opacity: 1;
        transform: translateY(0);
    }
}

@keyframes rowIn {
    from { opacity: 0; transform: translateY(6px); }
    to { opacity: 1; transform: translateY(0); }
}

.table-row {
    animation: rowIn 0.35s cubic-bezier(.2,.7,.3,1) both;
}
/* Cascading stagger so a filter/sort/search swap reads as one smooth
   transition instead of all rows popping in at once. Capped at 14 rows —
   beyond that the extra delay isn't perceptible and just slows things down. */
.table-row:nth-child(1) { animation-delay: 0.00s; }
.table-row:nth-child(2) { animation-delay: 0.03s; }
.table-row:nth-child(3) { animation-delay: 0.06s; }
.table-row:nth-child(4) { animation-delay: 0.09s; }
.table-row:nth-child(5) { animation-delay: 0.12s; }
.table-row:nth-child(6) { animation-delay: 0.15s; }
.table-row:nth-child(7) { animation-delay: 0.18s; }
.table-row:nth-child(8) { animation-delay: 0.21s; }
.table-row:nth-child(9) { animation-delay: 0.24s; }
.table-row:nth-child(10) { animation-delay: 0.27s; }
.table-row:nth-child(11) { animation-delay: 0.30s; }
.table-row:nth-child(12) { animation-delay: 0.33s; }
.table-row:nth-child(13) { animation-delay: 0.36s; }
.table-row:nth-child(n+14) { animation-delay: 0.39s; }

/* Smooth crossfade for the table body itself while a new filter/sort/search
   result set is swapping in (toggled briefly in JS). */
.table-container {
    transition: opacity 0.15s ease;
}
.table-container.is-swapping {
    opacity: 0.45;
}

/* Toasts */
#toastStack {
    position: fixed;
    bottom: 24px;
    right: 24px;
    z-index: 200;
    display: flex;
    flex-direction: column;
    gap: 10px;
    pointer-events: none;
}

.toast {
    pointer-events: auto;
    min-width: 260px;
    max-width: 360px;
    background: white;
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-lg);
    border-left: 4px solid var(--primary);
    padding: 13px 16px;
    display: flex;
    align-items: flex-start;
    gap: 10px;
    font-size: 13.5px;
    color: var(--ink-900);
    font-weight: 500;
    animation: toastIn 0.3s cubic-bezier(.2,.8,.3,1);
}

.toast.error { border-left-color: var(--danger); }
.toast.success { border-left-color: var(--success); }
.toast i { margin-top: 1px; }
.toast.success i { color: var(--success); }
.toast.error i { color: var(--danger); }
.toast.info i { color: var(--info); }

.toast.leaving {
    animation: toastOut 0.25s ease forwards;
}

@keyframes toastIn {
    from { opacity: 0; transform: translateX(24px) scale(0.96); }
    to { opacity: 1; transform: translateX(0) scale(1); }
}

@keyframes toastOut {
    from { opacity: 1; transform: translateX(0); }
    to { opacity: 0; transform: translateX(24px); }
}

/* Scrollbar */
::-webkit-scrollbar {
    width: 8px;
    height: 8px;
}

::-webkit-scrollbar-track {
    background: transparent;
}

::-webkit-scrollbar-thumb {
    background: #cbd5e1;
    border-radius: 10px;
}

::-webkit-scrollbar-thumb:hover {
    background: #94a3b8;
}

:focus-visible {
    outline: 2px solid var(--primary);
    outline-offset: 2px;
}

/* Native browser printing (Ctrl+P), as a fallback to the Export PDF button
   (which renders via jsPDF at format:'a4' — see exportPDF()). Everything
   except the voucher paper is hidden so the printout is just the form.
   Margin: Excel's "Narrow" preset (0.75in top/bottom, 0.25in left/right),
   matching exportPDF() and .dv-page-frame below so Preview, Download PDF,
   and Print all look the same.
   @page margin is 0 because some browsers ignore @page's own margin
   depending on the print dialog's "Margins" setting, falling back to a much
   larger default; #pdfContent is positioned at the exact margin offset
   instead so it's never at the mercy of that setting. The sheet keeps its
   natural 210mm design width — fitPdfContentToPage() below stretches it to
   exactly fill the margin box on both axes just before printing, so it
   always lands on one page with no clipping and no extra blank border. */
@page {
    size: A4;
    margin: 0;
}
@media print {
    body * { visibility: hidden; }
    #pdfContent, #pdfContent * { visibility: visible; }
    #pdfContent {
        /* !important overrides #pdfContent's own inline position:relative
           (set in buildDVHtml()) — an inline style otherwise beats this
           rule regardless of specificity, leaving the element in normal
           flow instead of at the offset below. */
        position: absolute !important;
        left: 6.35mm; /* 0.25in */
        top: 19.05mm; /* 0.75in */
        box-shadow: none;
        border: none;
        transform-origin: top left;
    }
    /* .dv-page-frame only exists to frame the paper for on-screen Preview;
       it must contribute no box of its own to the print output. */
    .dv-page-frame {
        all: unset;
        display: contents;
    }
}

/* Frames #pdfContent in the Preview modal with the same margin as Download
   PDF and Print above, so what's shown on-screen is a true WYSIWYG. */
.dv-page-frame {
    width: 210mm;
    min-height: 297mm;
    box-sizing: border-box;
    padding: 0.75in 0.25in;
    background: var(--surface-muted);
    margin: 0 auto;
    display: flex;
    justify-content: center;
}
.dv-page-frame > #pdfContent {
    box-shadow: 0 4px 18px rgba(0,0,0,0.12);
}

/* NOTE: an older, unused set of DV styles (a second .dv-paper/.dv-input
   definition plus dv-qr-corner, dv-qr-inline, dv-logo-left/right, dv-row,
   dv-cell, dv-label, dv-textarea, dv-checkline) used to live here. It was
   left over from a pre-grid version of this form, was never referenced by
   any markup, and its duplicate .dv-paper/.dv-input rules were silently
   overriding the real definitions above (forcing a fixed 210mm width and a
   9.5pt font onto the live Create DV grid), which is what broke the
   layout/alignment. Removed. */
.dv-mode-radio {
    appearance: none; -webkit-appearance: none; -moz-appearance: none;
    width: 10px; height: 10px; margin: 0; padding: 0;
    border: 1px solid #000; border-radius: 0;
    background: #fff; position: relative; display: inline-block;
    vertical-align: middle; box-sizing: border-box;
}
.dv-mode-radio:checked::after {
    content: ''; position: absolute; left: 1px; top: 1px; right: 1px; bottom: 1px; background: #000;
}
</style>
</head>
<body class="min-h-screen">
<div id="toastStack"></div>
<!-- Header -->
<header class="glass sticky top-0 z-40">
    <div class="max-w-7xl mx-auto px-6 py-4">
        <div class="flex items-center justify-between">
            <div class="flex items-center gap-4">
                <div class="w-11 h-11 rounded-xl flex items-center justify-center overflow-hidden bg-white shadow-sm" style="border: 1px solid rgba(255,255,255,0.5);">
                    <img src="<?= $philfidaHeaderLogo ?>" alt="PhilFIDA Logo" class="w-full h-full object-contain p-1">
                </div>
                <div>
                    <h1 class="text-xl font-bold font-poppins" style="color: #ffffff; letter-spacing: 0.3px;">
                        PhilFIDA RO8
                    </h1>
                    <p class="text-sm font-medium" style="color: rgba(255,255,255,0.8);">Disbursement Voucher Tracking System</p>
                </div>
            </div>
            <div class="flex items-center gap-3">
                <div class="header-user-chip">
                    <div class="header-avatar">
                        <?= strtoupper(substr($_SESSION['full_name'] ?? 'A', 0, 1)) ?>
                    </div>
                    <div class="text-left">
                        <div class="text-sm font-semibold leading-tight" style="color: #ffffff;"><?= htmlspecialchars($_SESSION['full_name'] ?? 'Administrator') ?></div>
                        <div class="text-xs font-semibold" style="color: var(--gold-light); text-transform: uppercase; letter-spacing: 0.4px;">
                            <?= ($_SESSION['role'] ?? 'user') === 'admin' ? 'Admin' : 'User' ?>
                        </div>
                    </div>
                </div>
                <a href="logout.php" title="Sign out" class="header-logout">
                    <i class="fas fa-right-from-bracket"></i>
                </a>
            </div>
        </div>
    </div>
</header>

<main class="max-w-7xl mx-auto px-6 py-8">
    <!-- Welcome Hero -->
    <section class="dashboard-hero fade-in">
        <div>
            <div class="hero-greeting">Welcome back, <?= htmlspecialchars(explode(' ', $_SESSION['full_name'] ?? 'User')[0]) ?> 👋</div>
            <p class="hero-sub">Manage and track all disbursement vouchers from one dashboard.</p>
            <div class="hero-date"><i class="fas fa-calendar-day"></i> <span id="todayDate"></span></div>
        </div>
        <div class="hero-actions">
            <button onclick="openCreateDV()" class="btn btn-success">
                <i class="fas fa-file-signature"></i> Create DV
            </button>
        </div>
    </section>

    <!-- Stats Cards -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-5 mb-7 fade-in" style="animation-delay: 0.05s;">
        <!-- Total Vouchers -->
        <div class="stat-card" data-stat="total" onclick="setStatusFilter('total', this)" title="Show all vouchers">
            <span class="stat-check"><i class="fas fa-check"></i></span>
            <div class="stat-icon total">
                <i class="fas fa-file-invoice"></i>
            </div>
            <div class="text-sm font-semibold text-slate-500 uppercase tracking-wide">Total Vouchers</div>
            <div class="text-3xl font-bold mt-2 count-up" style="color: var(--ink-900);" id="statTotal" data-value="<?= $initialStats['total'] ?>">0</div>
            <div class="text-xs text-slate-400 mt-2">All time records</div>
        </div>
        <!-- Received -->
        <div class="stat-card" data-stat="receiving" onclick="setStatusFilter('receiving', this)" title="Filter: vouchers that have been received">
            <span class="stat-check"><i class="fas fa-check"></i></span>
            <div class="stat-icon receiving">
                <i class="fas fa-inbox"></i>
            </div>
            <div class="text-sm font-semibold text-slate-500 uppercase tracking-wide">Received</div>
            <div class="text-3xl font-bold mt-2 count-up" style="color: #b45309;" id="statReceiving" data-value="<?= $initialStats['awaiting_receiving'] ?>">0</div>
            <div class="text-xs text-slate-400 mt-2">Vouchers received</div>
        </div>
        <!-- Released -->
        <div class="stat-card" data-stat="releasing" onclick="setStatusFilter('releasing', this)" title="Filter: vouchers that have been released">
            <span class="stat-check"><i class="fas fa-check"></i></span>
            <div class="stat-icon releasing">
                <i class="fas fa-paper-plane"></i>
            </div>
            <div class="text-sm font-semibold text-slate-500 uppercase tracking-wide">Released</div>
            <div class="text-3xl font-bold mt-2 count-up" style="color: #0369a1;" id="statReleasing" data-value="<?= $initialStats['awaiting_releasing'] ?>">0</div>
            <div class="text-xs text-slate-400 mt-2">Vouchers released</div>
        </div>
        <!-- Issuance of Check: Awaiting Releasing -->
        <div class="stat-card" data-stat="check" onclick="setStatusFilter('check', this)" title="Filter: check received but not yet released">
            <span class="stat-check" style="background: #6d28d9;"><i class="fas fa-check"></i></span>
            <div class="stat-icon" style="background: #ede9fe; color: #6d28d9;">
                <i class="fas fa-hand-holding-usd"></i>
            </div>
            <div class="text-sm font-semibold text-slate-500 uppercase tracking-wide">Issuance of Check</div>
            <div class="text-3xl font-bold mt-2 count-up" style="color: #6d28d9;" id="statCheckReleasing" data-value="<?= $initialStats['awaiting_check_releasing'] ?>">0</div>
            <div class="text-xs text-slate-400 mt-2">Check releasing</div>
        </div>
        <!-- Completed -->
        <div class="stat-card" data-stat="completed" onclick="setStatusFilter('completed', this)" title="Filter: completed vouchers">
            <span class="stat-check"><i class="fas fa-check"></i></span>
            <div class="stat-icon completed">
                <i class="fas fa-check-circle"></i>
            </div>
            <div class="text-sm font-semibold text-slate-500 uppercase tracking-wide">Completed</div>
            <div class="text-3xl font-bold mt-2 count-up" style="color: var(--primary-dark);" id="statCompleted" data-value="<?= $initialStats['completed'] ?>">0</div>
            <div class="text-xs text-slate-400 mt-2">Successfully processed</div>
        </div>
    </div>

    <!-- Toolbar: Search & Filters -->
    <div class="toolbar-card fade-in" style="animation-delay: 0.1s;">
        <div class="flex flex-wrap gap-3">
            <button onclick="openScanner()" class="btn btn-primary">
                <i class="fas fa-qrcode"></i>
                Scan QR
            </button>
            <button onclick="openNewVoucher()" class="btn btn-success">
                <i class="fas fa-plus-circle"></i>
                New Voucher
            </button>
            <button onclick="spinRefresh(this)" class="btn" style="background: var(--surface-muted); color: var(--ink-700); border: 1.5px solid var(--border);">
                <i class="fas fa-sync-alt" id="refreshIcon"></i>
                Refresh
            </button>
        </div>
        <div class="flex-1 min-w-[200px]">
            <div class="search-container">
                <i class="fas fa-search search-icon"></i>
                <input type="text" id="searchInput" placeholder="Search by DV No., Payee, or Particulars..."
                    class="input-field search-input" oninput="handleSearch(); document.getElementById('searchKbdHint').style.display = this.value ? 'none' : '';"
                    onfocus="document.getElementById('searchKbdHint').style.display='none';"
                    onblur="document.getElementById('searchKbdHint').style.display = this.value ? 'none' : '';">
                <kbd id="searchKbdHint" style="position:absolute; right:34px; top:50%; transform:translateY(-50%); font-size:10.5px; font-weight:600; color:var(--ink-400); background:var(--surface-muted); border:1px solid var(--border); border-radius:5px; padding:2px 6px; pointer-events:none;">/</kbd>
                <i class="fas fa-times clear-icon hidden" id="clearSearchBtn" onclick="clearSearch()"></i>
            </div>
        </div>
        <div class="toolbar-filters">
            <select id="yearFilter" class="input-field filter-select" onchange="loadVouchers()">
                <option value="">All Years</option>
            </select>
            <select id="monthFilter" class="input-field filter-select" onchange="loadVouchers()">
                <option value="">All Months</option>
                <option value="1">January</option>
                <option value="2">February</option>
                <option value="3">March</option>
                <option value="4">April</option>
                <option value="5">May</option>
                <option value="6">June</option>
                <option value="7">July</option>
                <option value="8">August</option>
                <option value="9">September</option>
                <option value="10">October</option>
                <option value="11">November</option>
                <option value="12">December</option>
            </select>
        </div>
    </div>

    <!-- Table -->
    <div class="table-container fade-in">
        <div class="table-header">
            <div class="flex items-center justify-between">
                <div>
                    <h2 class="text-lg font-bold font-poppins" style="color: var(--ink-900);">Voucher Records</h2>
                    <p class="text-sm text-slate-500 mt-1">Manage and track all disbursement vouchers</p>
                </div>
                <div class="flex items-center gap-3">
                    <span id="filterChipSlot"></span>
                    <div class="text-sm text-slate-500" id="resultsInfo">Loading...</div>
                </div>
            </div>
        </div>
        <div class="overflow-x-auto">
            <table class="w-full" id="recordsTable">
                <thead style="background: var(--surface-muted); border-bottom: 1px solid var(--border);">
                    <tr class="text-left text-xs uppercase font-semibold" style="letter-spacing: 0.6px; color: var(--ink-500); white-space: nowrap;">
                        <th class="px-6 py-4 sortable" data-sort="dv_no" onclick="sortBy('dv_no')">DV No. <i class="fas fa-arrow-up sort-icon"></i></th>
                        <th class="px-6 py-4 sortable" data-sort="date" onclick="sortBy('date')">Date <i class="fas fa-arrow-up sort-icon"></i></th>
                        <th class="px-6 py-4 sortable" data-sort="payee" onclick="sortBy('payee')">Payee <i class="fas fa-arrow-up sort-icon"></i></th>
                        <th class="px-6 py-4">Particulars</th>
                        <th class="px-6 py-4 text-right sortable" data-sort="gross_amount" onclick="sortBy('gross_amount')">Gross Amount <i class="fas fa-arrow-up sort-icon"></i></th>
                        <th class="px-6 py-4 text-right">Less Tax</th>
                        <th class="px-6 py-4 text-right sortable" data-sort="net_amount" onclick="sortBy('net_amount')">Net Amount <i class="fas fa-arrow-up sort-icon"></i></th>
                        <th class="px-6 py-4">Received</th>
                        <th class="px-6 py-4">Remarks</th>
                        <th class="px-6 py-4">Released</th>
                        <th class="px-6 py-4">Remarks</th>
                        <th class="px-6 py-4">Status</th>
                        <th class="px-6 py-4 text-center">Actions</th>
                    </tr>
                </thead>
                <tbody id="voucherTable" style="border-top: 1px solid var(--border-soft);">
                    <?php for ($i = 0; $i < 6; $i++): ?>
                    <tr style="border-bottom: 1px solid var(--border-soft);">
                        <?php for ($j = 0; $j < 13; $j++): ?>
                        <td class="px-6 py-4"><div class="skeleton-bar" style="width: <?= rand(50, 95) ?>%;"></div></td>
                        <?php endfor; ?>
                    </tr>
                    <?php endfor; ?>
                </tbody>
            </table>
        </div>
    </div>
</main>

<!-- Floating scroll-to-top button -->
<button id="scrollTopBtn" class="scroll-top-btn" onclick="window.scrollTo({top:0,behavior:'smooth'})" title="Back to top">
    <i class="fas fa-arrow-up"></i>
</button>

<!-- Modals -->
<!-- New Voucher Modal -->
<div id="newVoucherModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-5xl max-h-[95vh] overflow-y-auto">
        <div class="p-4 border-b border-slate-200 flex justify-between items-center sticky top-0 bg-white z-10">
            <div>
                <h2 class="text-xl font-bold font-poppins" style="color: var(--ink-900);">New Disbursement Voucher</h2>
                <p class="text-xs text-slate-500 mt-1">Quick fill-up form for tracking</p>
            </div>
            <div class="flex gap-2">
                <button onclick="saveVoucher()" class="btn btn-success">
                    <i class="fas fa-save"></i>
                    Save
                </button>
                <button onclick="closeModal('newVoucherModal')" class="btn" style="background: #f1f5f9; color: #475569;">
                    <i class="fas fa-times"></i>
                    Cancel
                </button>
            </div>
        </div>

        <div class="p-6 space-y-5" id="voucherPaperNew">

            <!-- DV No. -->
            <div class="flex items-center justify-between gap-4 p-4 rounded-xl" style="background: var(--accent-soft); border: 1px solid var(--border);">
                <div class="flex-1 min-w-0">
                    <label for="newDvNo" class="text-xs font-semibold uppercase tracking-wide" style="color: var(--primary-dark);">DV No.</label>
                    <input type="text" id="newDvNo" class="input-field font-poppins font-bold mt-1" style="font-size: 1.5rem;" placeholder="Enter DV No.">
                </div>
            </div>

            <!-- Payee / Particulars -->
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                    <label class="text-sm font-semibold text-slate-700 mb-1 block">Payee</label>
                    <input type="text" id="newPayee" class="input-field" placeholder="Payee name">
                </div>
                <div>
                    <label class="text-sm font-semibold text-slate-700 mb-1 block">Date</label>
                    <input type="date" id="newDate" class="input-field">
                </div>
            </div>
            <div>
                <label class="text-sm font-semibold text-slate-700 mb-1 block">Particulars</label>
                <textarea id="newParticulars" class="input-field" rows="3" placeholder="Description of disbursement..."></textarea>
            </div>

            <!-- Amounts -->
            <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                    <label class="text-sm font-semibold text-slate-700 mb-1 block">Gross Amount</label>
                    <input type="number" step="0.01" id="newGrossAmount" class="input-field" placeholder="0.00" oninput="calcNet()">
                </div>
                <div>
                    <label class="text-sm font-semibold text-slate-700 mb-1 block">Less Tax</label>
                    <input type="number" step="0.01" id="newLessTax" class="input-field" placeholder="0.00" oninput="calcNet()">
                </div>
                <div>
                    <label class="text-sm font-semibold text-slate-700 mb-1 block">Net Amount</label>
                    <input type="text" id="newNetAmount" class="input-field" style="background: var(--surface-muted); font-weight:700;" readonly value="0.00">
                </div>
            </div>

            <!-- Receiving, Processing, and Issuance of Check are tracked from the
                 Actions column on the table (Mark Received / Mark Released / etc.)
                 rather than being set here at creation time. -->
        </div>

    </div>
</div>

<!-- Create DV Modal — exact editable replica of the official DV form -->
<div id="createDVModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-5xl max-h-[95vh] overflow-y-auto">
        <div class="p-4 border-b border-slate-200 flex justify-between items-center sticky top-0 bg-white z-10">
            <div>
                <h2 class="text-xl font-bold font-poppins" style="color: var(--ink-900);">Create Disbursement Voucher</h2>
                <p class="text-xs text-slate-500 mt-1">Fill up the official DV form directly</p>
            </div>
            <div class="flex gap-2">
                <button onclick="submitCreateDV()" class="btn btn-success" id="dvSaveBtn">
                    <i class="fas fa-save"></i>
                    Save
                </button>
                <button onclick="exportCreateDVPDF()" class="btn btn-danger" id="dvExportPdfBtn">
                    <i class="fas fa-file-pdf"></i>
                    Export PDF
                </button>
                <button onclick="closeModal('createDVModal')" class="btn" style="background: #f1f5f9; color: #475569;">
                    <i class="fas fa-times"></i>
                    Cancel
                </button>
            </div>
        </div>

        <div class="p-6" style="overflow-x:auto;">
        <div class="dv-a4-frame">
        <div class="dv-paper" id="dvPaperSheet" style="padding: 0.25in 0.39in 0.2in 0.27in;">
<table class="dv-grid" style="width:100%; border-collapse:collapse; table-layout:fixed; font-family:'Times New Roman','Tinos',Times,serif;">
<colgroup>
<col style="width:2.401%">
<col style="width:2.154%">
<col style="width:1.958%">
<col style="width:1.044%">
<col style="width:1.436%">
<col style="width:1.632%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:3.474%">
<col style="width:1.763%">
<col style="width:1.632%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:4.374%">
<col style="width:2.350%">
<col style="width:1.632%">
<col style="width:4.374%">
<col style="width:1.958%">
<col style="width:2.154%">
<col style="width:1.632%">
<col style="width:4.374%">
<col style="width:2.088%">
<col style="width:1.632%">
<col style="width:2.220%">
<col style="width:1.240%">
</colgroup>
<tr style="height:10.5pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:2.25pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:27.0pt;">
<td style="border-top:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:9.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="3" colspan="27"><div style="position:relative; text-align:center; line-height:1.25;"><img src="<?= $daPhilfidaLogo ?? '' ?>" alt="" style="position:absolute; left:2px; top:0; width:42px; height:auto;" onerror="this.style.display='none'"><div style="font-weight:bold;">PHILIPPINE FIBER INDUSTRY DEVELOPMENT AUTHORITY</div><div>Rosvenil Subdivision, B. Aquino Avenue, Apitong Road, Tacloban City</div><div>Email: <span style="color:#0070C0; text-decoration:underline;">rotacloban@philfida.da.gov.ph</span> Website: <span style="color:#0070C0; text-decoration:underline;">www.philfida.da.gov.ph</span></div><div>Telephone Number: (053) 888-2428</div><img src="<?= $socotecLogo ?? '' ?>" alt="" style="position:absolute; right:2px; top:0; width:34px; height:auto;" onerror="this.style.display='none'"></div></td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">Fund Cluster : </td>
</tr>
<tr style="height:15.0pt;">
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"><input type="text" id="dvFundCluster" class="dv-cell-input" style="" placeholder=""></td>
</tr>
<tr style="height:15.0pt;">
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">Date : <input type="date" id="dvDate" class="dv-cell-input dv-inline-input"></td>
</tr>
<tr style="height:15.0pt;">
<td style="border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:14.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="27"><div style="display:flex; align-items:center; justify-content:center; gap:10px;"><span>DISBURSEMENT&nbsp; VOUCHER</span><div id="dvHeaderQR" style="width:40px; height:40px; display:flex; align-items:center; justify-content:center;"></div></div></td>
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">DV No. : <input type="text" id="dvNo" class="dv-cell-input dv-inline-input" oninput="updateDVQR()"></td>
</tr>
<tr style="height:6.0pt;">
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:9.75pt;">
<td style="border-top:2px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;font-size:8.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 2px;overflow:visible;white-space:nowrap" rowspan="3" colspan="6">Mode of Payment</td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="26"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-right:2px solid #000;padding:2px 6px;overflow:hidden" colspan="27">
<div style="display:flex;align-items:center;justify-content:center;gap:20px;flex-wrap:nowrap;">
<label style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;margin:0;"><input type="radio" name="dvModePayment" value="MDS Check" class="dv-mode-radio" style="margin-right:4px;">MDS Check</label>
<label style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;margin:0;"><input type="radio" name="dvModePayment" value="Commercial Check" class="dv-mode-radio" style="margin-right:4px;">Commercial Check</label>
<label style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;margin:0;"><input type="radio" name="dvModePayment" value="ADA" class="dv-mode-radio" style="margin-right:4px;">ADA</label>
<label style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;margin:0;"><input type="radio" name="dvModePayment" value="Others" class="dv-mode-radio" style="margin-right:4px;">Others (Please specify)</label>
</div>
</td>
</tr>
<tr style="height:14.25pt;">
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:top;padding:1px 3px;overflow:hidden"><input type="text" id="dvOthersSpecify" class="dv-cell-input" style="" placeholder=""></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.0pt;">
<td style="border-top:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap" rowspan="2" colspan="3">Payee</td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:11.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14"><input type="text" id="dvPayee" class="dv-cell-input" style="font-weight:bold;" placeholder="Full name of payee" oninput="updateDVQR()"></td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9">TIN/Employee No.:</td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">ORS/BURS No.: </td>
</tr>
<tr style="height:10.5pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9"><input type="text" id="dvTinEmployeeNo" class="dv-cell-input" style="" placeholder=""></td>
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"><input type="text" id="dvOrsBursNo" class="dv-cell-input" style="" placeholder=""></td>
</tr>
<tr style="height:12.0pt;">
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Address</td>
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="29"><input type="text" id="dvAddress" class="dv-cell-input" style="" placeholder=""></td>
</tr>
<tr style="height:12.0pt;">
</tr>
<tr style="height:28.25pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="20">Particulars</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">Responsibility Center</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:9.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="3">MFO/PAP</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">Amount</td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="17"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"><input type="text" id="dvResponsibilityCenter" class="dv-cell-input" style="" placeholder=""></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"><input type="text" id="dvMfoPap" class="dv-cell-input" style="" placeholder=""></td>
<td style="border-top:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"><input type="number" step="0.01" id="dvGrossAmount" class="dv-cell-input" style="text-align:right;" placeholder="0.00"  oninput="calcDVNet()"></td>
</tr>
<tr style="height:18.0pt;">
<td style="border-left:2px solid #000;border-right:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:top;padding:1px 3px;overflow:hidden" rowspan="8" colspan="20"><textarea id="dvParticulars" class="dv-cell-input dv-cell-textarea" rows="6" placeholder="Description of disbursement..."></textarea></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">Php</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4"><input type="number" step="0.01" id="dvNetAmount" class="dv-cell-input" style="text-align:right;font-weight:bold;" placeholder="0.00" readonly ></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"> </td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:16.5pt;">
<td style="border-left:2px solid #000;font-size:12.0pt;font-weight:bold;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="17">Amount Due . . .</td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">  </td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:3px double #000;border-left:1px solid #000;font-size:12.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">P</td>
<td style="border-top:1px solid #000;border-bottom:3px double #000;border-right:2px solid #000;font-size:12.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5"><input type="text" id="dvAmountDue" class="dv-cell-input" style="text-align:center;font-weight:bold;" placeholder="0.00" readonly></td>
</tr>
<tr style="height:17.5pt;">
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">A.</td>
<td style="border-top:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="32"> Certified:  Expenses/Cash Advance necessary,  lawful and  incurred under my direct supervision.</td>
</tr>
<tr style="height:9.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">  </td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:30.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:0.5px solid #000;font-size:11.0pt;font-weight:bold;text-align:center;vertical-align:bottom;padding:1px 3px 0px 3px;overflow:hidden" colspan="16"><input type="text" id="dvCertifiedName" class="dv-cell-input" style="font-weight:bold; width:100%; display:inline-block; text-align:center;" placeholder="Printed name"><input type="text" id="dvCertifiedDesignation" style="display:none;"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.5pt;">
<td style="border-left:2px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden" colspan="31"></td>
<td style="border-right:2px solid #000;font-size:8.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:10.5pt;">
<td style="border-left:2px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="font-size:8.0pt;font-style:italic;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="31"> Printed Name and Signature of Supervisor</td>
<td style="border-right:2px solid #000;font-size:8.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:6.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden" colspan="13"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:19.0pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">B.</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap"> Accounting Entry:</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.75pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="18">Account Title</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">UACS Code</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">Debit</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">Credit</td>
</tr>
<tr style="height:6.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.75pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"><input type="text" id="dvAccountTitle" class="dv-cell-input" style="" placeholder=""></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"><input type="text" id="dvUacsCode" class="dv-cell-input" style="" placeholder=""></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"><input type="number" step="0.01" id="dvDebit" class="dv-cell-input" style="text-align:right;" placeholder="0.00"  ></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"><input type="number" step="0.01" id="dvCredit" class="dv-cell-input" style="text-align:right;" placeholder="0.00"  ></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.75pt;">
<td style="border-bottom:2px solid #000;border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:16.0pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">C.</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">Certified:</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">D.</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="11">Approved for Payment</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:6.5pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"><input type="checkbox" id="dvChkCash" style="width:100%;height:100%;margin:0;"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;"> Cash available</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="7" colspan="15"></td>
</tr>
<tr style="height:4.5pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="7"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"><input type="checkbox" id="dvChkDebitAccount" style="width:100%;height:100%;margin:0;"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;"> Subject to Authority to Debit Account (when applicable)</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:7.5pt;">
<td style="border-left:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="18"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"><input type="checkbox" id="dvChkSupportingDocs" style="width:100%;height:100%;margin:0;"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;" colspan="2"> Supporting documents complete and amount claimed </td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;">proper</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:6.0pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.0pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Signature</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14"></td>
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Signature</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="11"></td>
</tr>
<tr style="height:14.0pt;">
</tr>
<tr style="height:15.0pt;">
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Printed Name</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14"><input type="text" id="dvSectionCName" class="dv-cell-input" style="font-weight:bold;" placeholder=""></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Printed Name</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="11"><input type="text" id="dvApprovedName" class="dv-cell-input" style="font-weight:bold;" placeholder=""></td>
</tr>
<tr style="height:14.0pt;">
</tr>
<tr style="height:15.65pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">Position</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:9.0pt;font-style:italic;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="14"><input type="text" id="dvSectionCPosition" class="dv-cell-input" style="" placeholder=""></td>
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">Position</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:9.0pt;font-style:italic;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="11"><input type="text" id="dvApprovedPosition" class="dv-cell-input" style="" placeholder=""></td>
</tr>
<tr style="height:9.0pt;">
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Date</td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14"><input type="date" id="dvSectionCDate" class="dv-cell-input"></td>
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Date</td>
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="11"><input type="date" id="dvApprovedDate" class="dv-cell-input"></td>
</tr>
<tr style="height:15.75pt;">
</tr>
<tr style="height:13.5pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">E. </td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">Receipt of Payment </td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">JEV  No.</td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="3"><input type="text" id="dvJevNo" class="dv-cell-input" style="" placeholder=""></td>
</tr>
<tr style="height:12.75pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="3">Check/   ADA No. :</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="9"><input type="text" id="dvCheckAdaNo" class="dv-cell-input" style="" placeholder=""></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="5">Date : <input type="date" id="dvReceiptDate" class="dv-cell-input dv-inline-input"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="9">Bank Name &amp; Account Number: <input type="text" id="dvBankNameAccount" class="dv-cell-input dv-inline-input"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:12.75pt;">
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Signature :</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="9"><input type="text" id="dvReceiptSignatureName" class="dv-cell-input" style="font-weight:bold;" placeholder=""></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="5">Date :</td>
<td style="border-top:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:9.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9">Printed Name: </td>
<td style="border-top:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4"></td>
</tr>
<tr style="height:14.25pt;">
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:9.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9"></td>
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="6"></td>
</tr>
<tr style="height:15.65pt;">
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="27">Official Receipt No. &amp; Date/Other Documents <input type="text" id="dvOfficialReceiptNo" class="dv-cell-input dv-inline-input"></td>
</tr>
<tr style="height:13.0pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;font-size:8.0pt;font-style:italic;text-align:right;vertical-align:top;padding:1px 3px;overflow:hidden" colspan="6">Revised: 08/2022</td>
</tr>
</table>
</div>
</div>
<div style="display:flex; align-items:center; gap:6px; margin-top:8px; font-size:9pt; color:#666; font-family:'Times New Roman','Tinos',Times,serif;">
    <em>Not on the official form — used only to compute the Amount above:</em>
    <label style="display:flex; align-items:center; gap:4px;">Less Tax:
        <input type="number" step="0.01" id="dvLessTax" class="dv-input" style="width:90px; border-bottom:1px solid #000;" placeholder="0.00" oninput="calcDVNet()">
    </label>
</div>
        </div>

    </div>
</div>


<!-- Scanner Modal -->
<div id="scannerModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-md">
        <div class="p-6 border-b border-slate-200 flex justify-between items-center">
            <div>
                <h2 class="text-xl font-bold font-poppins text-slate-800">Scan Voucher QR</h2>
                <p class="text-sm text-slate-500 mt-1">Point camera at a voucher's QR code</p>
            </div>
            <button onclick="closeScanner()" class="w-10 h-10 rounded-full flex items-center justify-center hover:bg-slate-100 transition">
                <i class="fas fa-times text-slate-600"></i>
            </button>
        </div>
        <div class="p-6">
            <div id="qr-reader" class="rounded-xl overflow-hidden mb-4"></div>
            <div class="text-center text-sm text-slate-500 mb-3">or use manually</div>
            <div class="flex gap-2">
                <input type="text" id="manualDv" placeholder="Type DV No." class="input-field flex-1">
                <button onclick="lookupManual()" class="btn btn-primary">
                    <i class="fas fa-search"></i>
                    Lookup
                </button>
            </div>
        </div>
    </div>
</div>

<!-- Detail Modal -->
<div id="detailModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-3xl max-h-[90vh] overflow-y-auto">
        <div class="p-6 border-b border-slate-200 flex justify-between items-center">
            <div>
                <h2 class="text-xl font-bold font-poppins text-slate-800" id="detailTitle">Voucher Details</h2>
                <p class="text-sm text-slate-500 mt-1" id="detailSubtitle"></p>
            </div>
            <div class="flex gap-2">
                <button onclick="previewDV(currentVoucher)" class="btn btn-danger">
                    <i class="fas fa-file-pdf"></i>
                    PDF
                </button>
                <button onclick="closeModal('detailModal')" class="w-10 h-10 rounded-full flex items-center justify-center hover:bg-slate-100 transition">
                    <i class="fas fa-times text-slate-600"></i>
                </button>
            </div>
        </div>
        <div class="p-6 space-y-4" id="detailBody"></div>
    </div>
</div>

<!-- QR Modal -->
<div id="qrModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-sm">
        <div class="p-6 border-b border-slate-200 flex justify-between items-center">
            <div>
                <h2 class="text-xl font-bold font-poppins text-slate-800">Voucher QR Code</h2>
                <p class="text-sm text-slate-500 mt-1">Scan to check status</p>
            </div>
            <button onclick="closeModal('qrModal')" class="w-10 h-10 rounded-full flex items-center justify-center hover:bg-slate-100 transition">
                <i class="fas fa-times text-slate-600"></i>
            </button>
        </div>
        <div class="p-8 flex flex-col items-center">
            <div id="qrDisplay" class="bg-white p-6 rounded-2xl border border-slate-200 shadow-md"></div>
            <div class="mt-6 text-center">
                <div class="text-lg font-bold text-slate-800" id="qrDvLabel"></div>
            </div>
            <div id="qrModalHint" style="display:none; margin-top:10px; text-align:center; font-size:12px; max-width:280px;"></div>
        </div>
    </div>
</div>

<!-- PDF Preview Modal -->
<div id="pdfPreviewModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-5xl max-h-[95vh] overflow-y-auto">
        <div class="p-4 border-b border-slate-200 flex justify-between items-center sticky top-0 bg-white z-10">
            <div>
                <h2 class="text-xl font-bold font-poppins text-slate-800">Disbursement Voucher Preview</h2>
                <p class="text-xs text-slate-500 mt-1">Review before downloading</p>
            </div>
            <div class="flex gap-2">
                <button onclick="exportPDF()" class="btn btn-danger">
                    <i class="fas fa-file-pdf"></i>
                    Download PDF
                </button>
                <button onclick="closeModal('pdfPreviewModal')" class="btn" style="background: #f1f5f9; color: #475569;">
                    <i class="fas fa-times"></i>
                    Close
                </button>
            </div>
        </div>
        <div class="overflow-x-auto bg-slate-100 p-6">
            <div id="pdfPreviewContent"></div>
        </div>
    </div>
</div>

<!-- Delete Confirmation Modal -->
<div id="deleteConfirmModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-md">
        <div class="p-6 border-b border-slate-200">
            <div class="flex items-center gap-4">
                <div class="w-14 h-14 rounded-full flex items-center justify-center" style="background: var(--danger);">
                    <i class="fas fa-exclamation-triangle text-white text-2xl"></i>
                </div>
                <div>
                    <h2 class="text-xl font-bold font-poppins text-slate-800">Delete Voucher</h2>
                    <p class="text-sm text-slate-500">This action cannot be undone</p>
                </div>
            </div>
        </div>
        <div class="p-6 space-y-4">
            <div class="bg-red-50 border-2 border-red-200 rounded-xl p-4">
                <p class="text-sm text-red-800 font-semibold mb-2 flex items-center gap-2">
                    <i class="fas fa-exclamation-circle"></i>
                    Warning
                </p>
                <p class="text-xs text-red-700">You are about to permanently delete this voucher. All associated data will be lost.</p>
            </div>
            <div class="bg-slate-50 rounded-xl p-4 border-2 border-slate-200">
                <p class="text-xs text-slate-500 mb-2">Voucher Details:</p>
                <p class="text-sm font-semibold text-slate-800" id="deleteVoucherDvNo"></p>
                <p class="text-xs text-slate-600" id="deleteVoucherPayee"></p>
                <p class="text-xs text-slate-600" id="deleteVoucherAmount"></p>
            </div>
        </div>
        <div class="p-6 border-t border-slate-200 flex justify-end gap-2">
            <button onclick="closeModal('deleteConfirmModal')" class="btn" style="background: #f1f5f9; color: #475569;">
                <i class="fas fa-times"></i>
                Cancel
            </button>
            <button onclick="confirmDelete()" class="btn btn-danger">
                <i class="fas fa-trash"></i>
                Delete Permanently
            </button>
        </div>
    </div>
</div>

<!-- Remarks Modal — shown when marking a voucher as Received or Released -->
<div id="remarksModal" class="hidden fixed inset-0 z-50 modal-overlay flex items-center justify-center p-4">
    <div class="modal-content w-full max-w-md">
        <div class="p-6 border-b border-slate-200">
            <div class="flex items-center gap-4">
                <div class="w-14 h-14 rounded-full flex items-center justify-center" id="remarksModalIcon" style="background: var(--primary);">
                    <i class="fas fa-inbox text-white text-2xl" id="remarksModalIconGlyph"></i>
                </div>
                <div>
                    <h2 class="text-xl font-bold font-poppins text-slate-800" id="remarksModalTitle">Mark as Received</h2>
                    <p class="text-sm text-slate-500" id="remarksModalSubtitle">Add an optional remark for this stage</p>
                </div>
            </div>
        </div>
        <div class="p-6 space-y-4">
            <div class="bg-slate-50 rounded-xl p-4 border-2 border-slate-200">
                <p class="text-xs text-slate-500 mb-1">Voucher</p>
                <p class="text-sm font-semibold text-slate-800" id="remarksVoucherDvNo"></p>
                <p class="text-xs text-slate-600" id="remarksVoucherPayee"></p>
            </div>
            <div>
                <label class="text-sm font-semibold text-slate-700 mb-1 block" for="remarksInput">Remarks</label>
                <textarea id="remarksInput" class="input-field" rows="3" placeholder="Remarks..."></textarea>
            </div>
        </div>
        <div class="p-6 border-t border-slate-200 flex justify-end gap-2">
            <button onclick="closeModal('remarksModal')" class="btn" style="background: #f1f5f9; color: #475569;">
                <i class="fas fa-times"></i>
                Cancel
            </button>
            <button onclick="confirmRemarks()" class="btn btn-primary" id="remarksConfirmBtn">
                <i class="fas fa-check"></i>
                Confirm
            </button>
        </div>
    </div>
</div>

<script>
let html5QrCode = null;
const MONTH_NAMES = ['January','February','March','April','May','June','July','August','September','October','November','December'];
let currentVoucher = null;
let searchTimeout = null;
let voucherToDelete = null;

/* ===== Interactive dashboard state: stat-card filter + sortable columns ===== */
let lastVouchers = [];           // last batch fetched from the server (already server-filtered by search/year/month)
let lastSearchTerm = '';
let activeStatusFilter = null;   // 'total' | 'receiving' | 'releasing' | 'check' | 'completed' | null
const STATUS_LABELS = { total: 'All Vouchers', receiving: 'Received', releasing: 'Released', check: 'Issuance of Check', completed: 'Completed' };
let sortColumn = null;           // dv_no | date | payee | gross_amount | net_amount
let sortDir = 1;                 // 1 = asc, -1 = desc
// Delete is an Admin-only action — Users can still track vouchers through
// every stage, they just can't remove records from history.
const IS_ADMIN = <?= ($_SESSION['role'] ?? 'user') === 'admin' ? 'true' : 'false' ?>;
const CSRF_TOKEN = "<?= $_SESSION['csrf_token'] ?>";
const PHILFIDA_LOGO = "<?= $philfidaLogo ?>";
const BAGONG_LOGO = "<?= $bagongLogo ?>";
const DA_PHILFIDA_LOGO = "<?= $daPhilfidaLogo ?>";
const SOCOTEC_LOGO = "<?= $socotecLogo ?>";

// Shared POST helper for every state-changing ?action= endpoint (create,
// delete, mark_received, mark_released, mark_check_received/released).
// Centralizes the CSRF header and JSON boilerplate that used to be repeated
// at every call site.
async function postJSON(action, data) {
    const res = await fetch('?action=' + action, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': CSRF_TOKEN },
        body: JSON.stringify(data)
    });
    return res.json();
}

function escapeRegExp(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// Escapes any user-entered value before it goes into an innerHTML template.
// Vouchers (dv_no, payee, particulars, remarks, etc.) are free-text fields —
// without this, someone entering e.g. `<img src=x onerror=...>` as a Payee
// would get their script executed in the browser of every other person
// (including Admins) who views the table, voucher detail, or PDF preview.
function esc(value) {
    if (value === null || value === undefined) return '';
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// For values interpolated inside an inline onclick="fn('...')" JS string
// literal (e.g. a DV No. used as showQR('${dv_no}')). esc() alone isn't
// enough here: the browser decodes HTML entities while parsing the
// attribute BEFORE handing the text to the JS parser, so an HTML-escaped
// quote (&#39;) still comes back as a literal ' in time to break out of
// the string. Escape backslashes/quotes for JS first, then make the result
// safe as HTML attribute text.
function escJsAttr(value) {
    return String(value ?? '')
        .replace(/\\/g, '\\\\')
        .replace(/'/g, "\\'")
        .replace(/&/g, '&amp;')
        .replace(/"/g, '&quot;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}

function calcNet() {
    const gross = parseFloat(document.getElementById('newGrossAmount').value) || 0;
    const lessTax = parseFloat(document.getElementById('newLessTax').value) || 0;
    const net = gross - lessTax;
    document.getElementById('newNetAmount').value = net.toFixed(2);
}

/* ===== QR base URL: makes sure codes are actually scannable from a phone =====
   A QR built from window.location.origin only works if a phone can reach
   that exact address. That's fine on a real domain, but on a LAN dev/office
   setup the dashboard is usually opened as http://localhost/... or
   http://127.0.0.1/..., which means nothing to a phone on the same WiFi — it
   has no idea that "localhost" refers to this particular computer. */
const UNREACHABLE_QR_HOSTS = ['localhost', '127.0.0.1', '::1', '0.0.0.0'];

function getQrBaseUrl() {
    const saved = localStorage.getItem('dvQrBaseUrl');
    if (saved) return saved.replace(/\/+$/, '');
    return window.location.origin + window.location.pathname;
}

function isQrHostUnreachable() {
    return UNREACHABLE_QR_HOSTS.includes(window.location.hostname) && !localStorage.getItem('dvQrBaseUrl');
}

/* Lets someone type in the LAN address their phone should use instead
   (e.g. http://192.168.1.20/dashboard.php) — saved locally in this browser
   and reused for every QR this device generates from then on. */
function promptQrBaseUrl() {
    const current = localStorage.getItem('dvQrBaseUrl') || '';
    const value = window.prompt(
        "Enter the address your phone should use to reach this dashboard,\n" +
        "e.g. http://192.168.1.20/dashboard.php\n\n" +
        "Find your computer's LAN IP with \"ipconfig\" (Windows) or \"ifconfig\"/\"ip addr\" (Mac/Linux) " +
        "— use the IPv4 address on the same WiFi/network as your phone.\n\n" +
        "Leave this blank to go back to using this browser's own address.",
        current
    );
    if (value === null) return; // cancelled
    if (value.trim()) {
        localStorage.setItem('dvQrBaseUrl', value.trim());
    } else {
        localStorage.removeItem('dvQrBaseUrl');
    }
    updateDVQR();
    if (currentVoucher && currentVoucher.dv_no && document.getElementById('qrModal') && !document.getElementById('qrModal').classList.contains('hidden')) {
        showQR(currentVoucher.dv_no);
    }
}

/* Shows/hides the "won't scan from a phone" warning next to a given QR
   container, with a link to fix it via promptQrBaseUrl(). */
function renderQrReachabilityHint(containerId) {
    const el = document.getElementById(containerId);
    if (!el) return;
    if (isQrHostUnreachable()) {
        el.innerHTML = `<span style="color:#b91c1c;"><i class="fas fa-triangle-exclamation"></i> Won't scan from a phone (page opened via ${window.location.hostname}).</span>
            <button type="button" onclick="promptQrBaseUrl()" style="color:#0f6b4a; font-weight:600; text-decoration:underline; background:none; border:none; cursor:pointer; padding:0; font-size:inherit;">Fix this</button>`;
        el.style.display = '';
    } else {
        el.innerHTML = '';
        el.style.display = 'none';
    }
}

function calcDVNet() {
    const gross = parseFloat(document.getElementById('dvGrossAmount').value) || 0;
    const lessTax = parseFloat(document.getElementById('dvLessTax').value) || 0;
    const net = gross - lessTax;
    document.getElementById('dvNetAmount').value = net.toFixed(2);
    document.getElementById('dvAmountDue').value = net.toFixed(2);
    updateDVQR();
}

/* Builds the URL encoded in the Create-DV QR: hitting it (e.g. from a phone's
   camera app) registers the voucher immediately, stamping the scan moment as
   its Date — see the `register=1` handler at the top of this file. */
function buildQuickRegisterUrl() {
    const params = new URLSearchParams({
        register: '1',
        dv_no: document.getElementById('dvNo').value.trim(),
        payee: document.getElementById('dvPayee').value.trim(),
        particulars: document.getElementById('dvParticulars').value.trim(),
        gross_amount: document.getElementById('dvGrossAmount').value || '0',
        less_tax: document.getElementById('dvLessTax').value || '0',
        net_amount: document.getElementById('dvNetAmount').value || '0'
    });
    return getQrBaseUrl() + '?' + params.toString();
}

let dvQRDebounce = null;
function updateDVQR() {
    clearTimeout(dvQRDebounce);
    dvQRDebounce = setTimeout(() => {
        const c = document.getElementById('dvHeaderQR');
        if (!c) return;
        renderQrReachabilityHint('dvHeaderQRHint');
        const payee = document.getElementById('dvPayee').value.trim();
        c.innerHTML = '';
        if (!payee) {
            c.innerHTML = '<div style="font-size:6.5pt; color:#999; text-align:center; line-height:1.3;">Fill in Payee to generate QR</div>';
            return;
        }
        new QRCode(c, { text: buildQuickRegisterUrl(), width: 76, height: 76, colorDark: '#0a4d36', colorLight: '#ffffff', correctLevel: QRCode.CorrectLevel.M });
    }, 250);
}

async function openCreateDV() {
    // Reset every field on the DV form to a blank slate.
    const textFields = [
        'dvFundCluster','dvNo','dvOthersSpecify','dvPayee','dvTinEmployeeNo','dvOrsBursNo','dvAddress',
        'dvParticulars','dvResponsibilityCenter','dvMfoPap','dvGrossAmount','dvLessTax',
        'dvCertifiedName','dvCertifiedDesignation','dvAccountTitle','dvUacsCode','dvDebit','dvCredit',
        'dvSectionCName','dvSectionCPosition','dvApprovedName','dvApprovedPosition',
        'dvJevNo','dvCheckAdaNo','dvBankNameAccount','dvReceiptSignatureName','dvOfficialReceiptNo'
    ];
    textFields.forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
    document.getElementById('dvNetAmount').value = '0.00';
    document.getElementById('dvAmountDue').value = '0.00';
    document.querySelectorAll('input[name="dvModePayment"]').forEach(r => r.checked = false);
    ['dvChkCash','dvChkDebitAccount','dvChkSupportingDocs'].forEach(id => { document.getElementById(id).checked = false; });

    const today = new Date().toISOString().split('T')[0];
    document.getElementById('dvDate').value = today;
    document.getElementById('dvSectionCDate').value = '';
    document.getElementById('dvApprovedDate').value = '';
    document.getElementById('dvReceiptDate').value = '';

    try {
        const res = await fetch('?action=next_dv_no');
        const r = await res.json();
        if (r.dv_no) document.getElementById('dvNo').value = r.dv_no;
    } catch (e) { /* DV No. can still be filled manually if this fails */ }

    updateDVQR();
    openModal('createDVModal');
    // Wait a frame so the modal is actually laid out before measuring it.
    requestAnimationFrame(() => requestAnimationFrame(fitCreateDVToA4));
}

// The editable Create DV sheet is shown at its true, un-shrunk size (210mm
// wide, at least one A4 page tall via the .dv-a4-frame min-height) so the
// form and its text stay legible while filling it in. It's no longer
// squeezed down to force it onto exactly one page — that squeeze is only
// applied later, separately, when actually generating the PDF/print output
// (see fitPdfContentToPage() and exportPDF()), where fitting one physical
// page genuinely matters and the text no longer needs to stay editable-size.
function fitCreateDVToA4() {
    const sheet = document.getElementById('dvPaperSheet');
    if (!sheet) return;
    sheet.style.transform = 'none';
}
window.addEventListener('resize', () => {
    if (!document.getElementById('createDVModal').classList.contains('hidden')) fitCreateDVToA4();
});

function getCreateDVFormData() {
    const modePayment = document.querySelector('input[name="dvModePayment"]:checked');

    return {
        dv_no: document.getElementById('dvNo').value.trim(),
        payee: document.getElementById('dvPayee').value.trim(),
        particulars: document.getElementById('dvParticulars').value.trim(),
        gross_amount: parseFloat(document.getElementById('dvGrossAmount').value) || 0,
        less_tax: parseFloat(document.getElementById('dvLessTax').value) || 0,
        net_amount: parseFloat(document.getElementById('dvNetAmount').value) || 0,
        created_by: 'Clerk',
        date: document.getElementById('dvDate').value,
        fund_cluster: document.getElementById('dvFundCluster').value.trim(),
        mode_of_payment: modePayment ? modePayment.value : '',
        others_specify: document.getElementById('dvOthersSpecify').value.trim(),
        tin_employee_no: document.getElementById('dvTinEmployeeNo').value.trim(),
        ors_burs_no: document.getElementById('dvOrsBursNo').value.trim(),
        address: document.getElementById('dvAddress').value.trim(),
        responsibility_center: document.getElementById('dvResponsibilityCenter').value.trim(),
        mfo_pap: document.getElementById('dvMfoPap').value.trim(),
        certified_by_name: document.getElementById('dvCertifiedName').value.trim(),
        certified_by_designation: document.getElementById('dvCertifiedDesignation').value.trim(),
        certified_by_date: '',
        accounting_account_title: document.getElementById('dvAccountTitle').value.trim(),
        accounting_uacs_code: document.getElementById('dvUacsCode').value.trim(),
        accounting_debit: parseFloat(document.getElementById('dvDebit').value) || 0,
        accounting_credit: parseFloat(document.getElementById('dvCredit').value) || 0,
        section_c_name: document.getElementById('dvSectionCName').value.trim(),
        section_c_position: document.getElementById('dvSectionCPosition').value.trim(),
        section_c_date: document.getElementById('dvSectionCDate').value,
        approved_by_name: document.getElementById('dvApprovedName').value.trim(),
        approved_by_position: document.getElementById('dvApprovedPosition').value.trim(),
        approved_by_date: document.getElementById('dvApprovedDate').value,
        check_ada_no: document.getElementById('dvCheckAdaNo').value.trim(),
        bank_name_account: document.getElementById('dvBankNameAccount').value.trim(),
        receipt_signature_name: document.getElementById('dvReceiptSignatureName').value.trim(),
        receipt_date: document.getElementById('dvReceiptDate').value,
        official_receipt_no: document.getElementById('dvOfficialReceiptNo').value.trim(),
        jev_no: document.getElementById('dvJevNo').value.trim()
        // Receiving, Processing, and Issuance of Check are intentionally left
        // unset on creation — they're stamped later via the Actions buttons
        // on the table, so a new voucher always starts out as "Pending".
    };
}

function exportCreateDVPDF() {
    const data = getCreateDVFormData();
    if (!data.payee) {
        toast('Payee is required before exporting.', 'error');
        return;
    }
    currentVoucher = data;
    previewDV(data);
}

async function submitCreateDV() {
    const btn = document.getElementById('dvSaveBtn');
    const data = getCreateDVFormData();

    if (!data.payee) {
        toast('Payee is required.', 'error');
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Saving...';

    try {
        const r = await postJSON('create', data);
        if (r.success) {
            closeModal('createDVModal');
            if (data.dv_no) showQR(data.dv_no);
            loadVouchers();
            toast('Disbursement Voucher saved successfully', 'success');
        } else {
            toast(r.error || 'Failed to save voucher.', 'error');
        }
    } catch (e) {
        toast('Failed to save voucher.', 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-save"></i> Save';
    }
}

function openModal(id) { document.getElementById(id).classList.remove('hidden'); }
function closeModal(id) { document.getElementById(id).classList.add('hidden'); }

function voucherScanUrl(dv) {
    return getQrBaseUrl() + '?dv=' + encodeURIComponent(dv);
}

async function openNewVoucher() {
    const fields = ['newPayee','newParticulars','newGrossAmount','newLessTax'];
    fields.forEach(id => { const el = document.getElementById(id); if(el) el.value = ''; });
    document.getElementById('newNetAmount').value = '0.00';

    const today = new Date().toISOString().split('T')[0];
    document.getElementById('newDate').value = today;
    // Receiving, Processing, and Issuance of Check are no longer set here —
    // a new voucher starts as Pending and moves through those stages via
    // the Actions buttons on the table.

    document.getElementById('newDvNo').value = '';
    try {
        const res = await fetch('?action=next_dv_no');
        const r = await res.json();
        if (r.dv_no) {
            document.getElementById('newDvNo').value = r.dv_no;
        }
    } catch (e) { /* DV No. can still be filled manually if this fails */ }

    openModal('newVoucherModal');
}

async function saveVoucher() {
    const data = {
        dv_no: document.getElementById('newDvNo').value.trim(),
        payee: document.getElementById('newPayee').value.trim(),
        particulars: document.getElementById('newParticulars').value.trim(),
        gross_amount: parseFloat(document.getElementById('newGrossAmount').value) || 0,
        less_tax: parseFloat(document.getElementById('newLessTax').value) || 0,
        net_amount: parseFloat(document.getElementById('newNetAmount').value) || 0,
        created_by: 'Clerk',
        date: document.getElementById('newDate').value
        // Receiving, Processing, and Issuance of Check are intentionally left
        // unset on creation — they're stamped later via the Actions buttons
        // on the table (Mark Received / Mark Released / etc.), so a new
        // voucher always starts out as "Pending".
    };

    const r = await postJSON('create', data);
    if (r.success) {
        closeModal('newVoucherModal');
        loadVouchers();
        toast('Voucher saved successfully', 'success');
    } else {
        toast(r.error || 'Failed to save voucher.', 'error');
    }
}

function showQR(dvNo) {
    document.getElementById('qrDvLabel').textContent = dvNo;
    const c = document.getElementById('qrDisplay'); c.innerHTML = '';
    new QRCode(c, { text: voucherScanUrl(dvNo), width: 220, height: 220, colorDark: '#065f46', colorLight: '#ffffff', correctLevel: QRCode.CorrectLevel.H });
    renderQrReachabilityHint('qrModalHint');
    openModal('qrModal');
}

function formatDate(d) { if(!d) return '—'; return new Date(d).toLocaleDateString('en-US', {month:'short',day:'numeric',year:'numeric'}); }

async function loadVouchers() {
    const search = document.getElementById('searchInput').value.trim();
    const year = document.getElementById('yearFilter').value;
    const month = document.getElementById('monthFilter').value;
    const p = new URLSearchParams({ action: 'list' });
    if (search) p.append('search', search);
    if (year) p.append('year', year);
    if (month) p.append('month', month);

    const tbody = document.getElementById('voucherTable');

    try {
        const res = await fetch('?' + p.toString());
        const vouchers = await res.json();

        if (vouchers.error) {
            tbody.innerHTML = `<tr><td colspan="13" class="px-6 py-12 text-center text-red-500">
                <i class="fas fa-exclamation-circle text-4xl mb-3"></i>
                <div>${vouchers.error}</div>
            </td></tr>`;
            return;
        }

        lastVouchers = vouchers;
        lastSearchTerm = search;
        renderVoucherTable();
    } catch(e) {
        console.error(e);
        tbody.innerHTML = `<tr><td colspan="13" class="px-6 py-12 text-center text-red-500">
            <i class="fas fa-exclamation-triangle text-4xl mb-3"></i>
            <div>${e.message}</div>
        </td></tr>`;
    }
}

/* Matches a voucher against a stat-card filter key, mirroring the SQL used for $initialStats */
function matchesStatusFilter(v, key) {
    switch (key) {
        case 'receiving': return !!v.received_at;
        case 'releasing': return !!v.released_at;
        case 'check': return !!v.check_received_at && !v.check_released_at;
        case 'completed': return !!v.released_at;
        default: return true; // 'total' or no filter
    }
}

// Briefly dips the table's opacity before re-rendering, so switching a
// filter/sort feels like one smooth transition rather than an instant swap.
function swapTable(renderFn) {
    const container = document.querySelector('.table-container');
    if (!container) { renderFn(); return; }
    container.classList.add('is-swapping');
    requestAnimationFrame(() => {
        setTimeout(() => {
            renderFn();
            requestAnimationFrame(() => container.classList.remove('is-swapping'));
        }, 110);
    });
}

function setStatusFilter(key, el) {
    const wasActive = el.classList.contains('is-active');
    document.querySelectorAll('.stat-card').forEach(c => c.classList.remove('is-active'));
    activeStatusFilter = wasActive ? null : key;
    if (!wasActive) el.classList.add('is-active');
    swapTable(renderVoucherTable);
}

function clearStatusFilter() {
    activeStatusFilter = null;
    document.querySelectorAll('.stat-card').forEach(c => c.classList.remove('is-active'));
    swapTable(renderVoucherTable);
}

function sortBy(col) {
    sortDir = (sortColumn === col) ? -sortDir : 1;
    sortColumn = col;
    document.querySelectorAll('#recordsTable thead th.sortable').forEach(th => {
        th.classList.remove('sort-asc', 'sort-desc');
        if (th.dataset.sort === col) th.classList.add(sortDir === 1 ? 'sort-asc' : 'sort-desc');
    });
    swapTable(renderVoucherTable);
}

function renderVoucherTable() {
    const tbody = document.getElementById('voucherTable');
    const info = document.getElementById('resultsInfo');
    const clearBtn = document.getElementById('clearSearchBtn');
    const chipSlot = document.getElementById('filterChipSlot');
    const search = lastSearchTerm;
    const year = document.getElementById('yearFilter').value;
    const month = document.getElementById('monthFilter').value;

    chipSlot.innerHTML = activeStatusFilter
        ? `<span class="filter-chip"><i class="fas fa-filter" style="font-size:10px;"></i> ${STATUS_LABELS[activeStatusFilter] || activeStatusFilter}<button onclick="clearStatusFilter()" title="Clear filter"><i class="fas fa-times" style="font-size:9px;"></i></button></span>`
        : '';

    let vouchers = lastVouchers.filter(v => matchesStatusFilter(v, activeStatusFilter));

    if (sortColumn) {
        vouchers = vouchers.slice().sort((a, b) => {
            let av = a[sortColumn], bv = b[sortColumn];
            if (sortColumn === 'gross_amount' || sortColumn === 'net_amount') {
                return ((parseFloat(av) || 0) - (parseFloat(bv) || 0)) * sortDir;
            }
            if (sortColumn === 'date') {
                return ((av ? new Date(av).getTime() : 0) - (bv ? new Date(bv).getTime() : 0)) * sortDir;
            }
            av = (av || '').toString().toLowerCase();
            bv = (bv || '').toString().toLowerCase();
            if (av < bv) return -1 * sortDir;
            if (av > bv) return 1 * sortDir;
            return 0;
        });
    }

    if (!vouchers.length) {
        const monthName = month ? MONTH_NAMES[parseInt(month, 10) - 1] : '';
        const filterDesc = [search ? `"${search}"` : '', monthName, year ? `year ${year}` : '', activeStatusFilter ? STATUS_LABELS[activeStatusFilter] : ''].filter(Boolean).join(' in ');
        tbody.innerHTML = (search || year || month || activeStatusFilter)
            ? `<tr><td colspan="13" class="px-6 py-12 text-center text-slate-400">
                <i class="fas fa-search text-4xl mb-3"></i>
                <div>No vouchers found${filterDesc ? ' for ' + filterDesc : ''}</div>
               </td></tr>`
            : `<tr><td colspan="13" class="px-6 py-12 text-center text-slate-400">
                <i class="fas fa-inbox text-4xl mb-3"></i>
                <div>No vouchers yet. Click "New Voucher" to create one.</div>
               </td></tr>`;
        info.textContent = filterDesc ? `No results for ${filterDesc}` : 'No vouchers';
        clearBtn.classList.toggle('hidden', !search);
        return;
    }

    tbody.innerHTML = vouchers.map(v => {
            let status = 'Pending', statusIcon = 'fa-clock', statusClass = 'status-pending';
            if (v.released_at) { status = 'Completed'; statusIcon = 'fa-check-circle'; statusClass = 'status-completed'; }
            else if (v.received_at) { status = 'Awaiting Releasing'; statusIcon = 'fa-paper-plane'; statusClass = 'status-received'; }

            // Escape first, then highlight — so highlighting never reopens the
            // door to HTML/script injection via a crafted DV No./Payee/Particulars.
            let dn = esc(v.dv_no || '(No DV No.)'), py = esc(v.payee), pt = esc(v.particulars);
            if (search) {
                const r = new RegExp(`(${escapeRegExp(esc(search))})`, 'gi');
                dn = dn.replace(r, '<mark class="bg-emerald-100 text-emerald-800 px-1 rounded">$1</mark>');
                py = py.replace(r, '<mark class="bg-emerald-100 text-emerald-800 px-1 rounded">$1</mark>');
                pt = pt.replace(r, '<mark class="bg-emerald-100 text-emerald-800 px-1 rounded">$1</mark>');
            }

            // Three-stage action buttons: Received -> Released -> Issuance of Check
            const receivedBtn = v.received_at
                ? `<button class="action-btn is-done" title="Received on ${formatDate(v.received_at)}" style="color: #16a34a;"><i class="fas fa-inbox"></i></button>`
                : `<button onclick="promptRemarks(${v.id}, 'received')" class="action-btn" title="Mark as Received" style="color: #b45309;"><i class="fas fa-inbox"></i></button>`;

            const releasedBtn = !v.received_at
                ? `<button class="action-btn is-disabled" title="Mark as Received first"><i class="fas fa-paper-plane"></i></button>`
                : v.released_at
                ? `<button class="action-btn is-done" title="Released on ${formatDate(v.released_at)}" style="color: #16a34a;"><i class="fas fa-paper-plane"></i></button>`
                : `<button onclick="promptRemarks(${v.id}, 'released')" class="action-btn" title="Mark as Released" style="color: #0369a1;"><i class="fas fa-paper-plane"></i></button>`;

            const checkBtn = !v.released_at
                ? `<button class="action-btn is-disabled" title="Available after Released"><i class="fas fa-money-check-alt"></i></button>`
                : !v.check_received_at
                ? `<button onclick="markCheckReceived(${v.id}, true)" class="action-btn" title="Issuance of Check — Mark Received" style="color: #c2410c;"><i class="fas fa-money-check-alt"></i></button>`
                : !v.check_released_at
                ? `<button onclick="markCheckReleased(${v.id}, true)" class="action-btn" title="Issuance of Check — Mark Released" style="color: #6d28d9;"><i class="fas fa-money-check-alt"></i></button>`
                : `<button class="action-btn is-done" title="Check fully issued" style="color: #16a34a;"><i class="fas fa-money-check-alt"></i></button>`;

            return `<tr class="table-row" style="border-bottom: 1px solid var(--border-soft);">
                <td class="px-6 py-4 font-semibold font-poppins" style="cursor: pointer; color: var(--primary-dark);" onclick="viewVoucher(${v.id})" title="View full details">${dn}</td>
                <td class="px-6 py-4 text-sm" style="color: var(--ink-500);">${formatDate(v.date)}</td>
                <td class="px-6 py-4 font-medium" style="color: var(--ink-700);">${py}</td>
                <td class="px-6 py-4 max-w-xs truncate text-sm" style="color: var(--ink-500);">${pt}</td>
                <td class="px-6 py-4 text-right text-sm" style="color: var(--ink-500);">₱${(parseFloat(v.gross_amount)||0).toLocaleString('en-PH', {minimumFractionDigits:2, maximumFractionDigits:2})}</td>
                <td class="px-6 py-4 text-right text-sm" style="color: var(--ink-500);">₱${(parseFloat(v.less_tax)||0).toLocaleString('en-PH', {minimumFractionDigits:2, maximumFractionDigits:2})}</td>
                <td class="px-6 py-4 text-right font-bold font-poppins" style="color: var(--primary-dark);">₱${(parseFloat(v.net_amount)||0).toLocaleString('en-PH', {minimumFractionDigits:2, maximumFractionDigits:2})}</td>
                <td class="px-6 py-4 text-sm" style="color: var(--ink-500); white-space: nowrap;">${v.received_at ? formatDate(v.received_at) : '<span style="color: var(--ink-400);">—</span>'}</td>
                <td class="px-6 py-4 max-w-[160px] truncate text-sm" style="color: var(--ink-500);" title="${esc(v.received_remarks)}">${v.received_remarks ? esc(v.received_remarks) : '<span style="color: var(--ink-400);">—</span>'}</td>
                <td class="px-6 py-4 text-sm" style="color: var(--ink-500); white-space: nowrap;">${v.released_at ? formatDate(v.released_at) : '<span style="color: var(--ink-400);">—</span>'}</td>
                <td class="px-6 py-4 max-w-[160px] truncate text-sm" style="color: var(--ink-500);" title="${esc(v.released_remarks)}">${v.released_remarks ? esc(v.released_remarks) : '<span style="color: var(--ink-400);">—</span>'}</td>
                <td class="px-6 py-4">
                    <span class="status-pill ${statusClass}">
                        <i class="fas ${statusIcon}"></i>
                        ${status}
                    </span>
                </td>
                <td class="px-6 py-4 text-center">
                    <div class="action-group">
                        ${v.dv_no ? `<button onclick="showQR('${escJsAttr(v.dv_no)}')" class="action-btn" title="View QR" style="color: var(--primary);"><i class="fas fa-qrcode"></i></button>` : ''}
                        ${receivedBtn}
                        ${releasedBtn}
                        ${checkBtn}
                        ${IS_ADMIN ? `<button onclick="promptDelete(${v.id})" class="action-btn" title="Delete" style="color: #ef4444;"><i class="fas fa-trash"></i></button>` : ''}
                    </div>
                </td>
            </tr>`;
        }).join('');

        const monthName = month ? MONTH_NAMES[parseInt(month, 10) - 1] : '';
        const periodDesc = [monthName, year].filter(Boolean).join(' ');
        const statusDesc = activeStatusFilter ? STATUS_LABELS[activeStatusFilter] : '';
        const parts = [];
        parts.push(search ? `Found ${vouchers.length} matching "${search}"` : `Showing ${vouchers.length} voucher${vouchers.length === 1 ? '' : 's'}`);
        if (periodDesc) parts.push(`from ${periodDesc}`);
        if (statusDesc) parts.push(`· ${statusDesc}`);
        info.textContent = parts.join(' ');
        clearBtn.classList.toggle('hidden', !search);
}

async function viewVoucher(identifier) {
    // Table rows pass the numeric id; QR scans / manual lookup pass the DV No.
    const isId = typeof identifier === 'number' || /^\d+$/.test(String(identifier));
    const param = isId ? ('id=' + encodeURIComponent(identifier)) : ('dv=' + encodeURIComponent(identifier));
    const res = await fetch('?action=get&' + param);
    const v = await res.json();
    if(v.error) { toast(v.error, 'error'); return; }
    currentVoucher = v;
    document.getElementById('detailTitle').textContent = v.dv_no || 'Voucher #' + v.id;
    document.getElementById('detailSubtitle').textContent = v.payee;

    let status = 'Pending', statusIcon = 'fa-clock', statusClass = 'status-pending';
    if(v.released_at){status='Completed';statusIcon='fa-check-circle';statusClass='status-completed';}
    else if(v.received_at){status='Awaiting Releasing';statusIcon='fa-paper-plane';statusClass='status-received';}

    // Issuance of Check step (only relevant once the voucher itself is released)
    let checkStepHtml = '';
    if (v.released_at && !v.check_received_at) {
        checkStepHtml = `<button onclick="markCheckReceived(${v.id})" class="btn w-full" style="background: #c2410c; color: white;">
            <i class="fas fa-money-check-alt"></i>
            Mark Check as Received
        </button>`;
    } else if (v.check_received_at && !v.check_released_at) {
        checkStepHtml = `<button onclick="markCheckReleased(${v.id})" class="btn w-full" style="background: #6d28d9; color: white;">
            <i class="fas fa-hand-holding-usd"></i>
            Mark Check as Released
        </button>`;
    } else if (v.check_released_at) {
        checkStepHtml = `<div class="text-sm text-center text-emerald-700 font-semibold bg-emerald-50 border border-emerald-200 rounded-xl py-2">
            <i class="fas fa-check-double"></i> Check fully released
        </div>`;
    }

    document.getElementById('detailBody').innerHTML = `
    <div class="flex justify-between items-center">
        <span class="text-sm font-semibold text-slate-500">Status</span>
        <span class="status-pill ${statusClass}">
            <i class="fas ${statusIcon}"></i>
            ${status}
        </span>
    </div>
    <div class="grid grid-cols-2 gap-4">
        <div class="bg-slate-50 rounded-xl p-4 border border-slate-200">
            <div class="text-xs text-slate-500 font-semibold mb-1">Date</div>
            <div class="font-bold text-slate-800">${formatDate(v.date)}</div>
        </div>
        <div class="bg-slate-50 rounded-xl p-4 border border-slate-200">
            <div class="text-xs text-slate-500 font-semibold mb-1">Fund Cluster</div>
            <div class="font-bold text-slate-800">${esc(v.fund_cluster) || '—'}</div>
        </div>
        <div class="bg-slate-50 rounded-xl p-4 border border-slate-200">
            <div class="text-xs text-slate-500 font-semibold mb-1">Payee</div>
            <div class="font-bold text-slate-800">${esc(v.payee)}</div>
        </div>
        <div class="bg-slate-50 rounded-xl p-4 border border-slate-200">
            <div class="text-xs text-slate-500 font-semibold mb-1">TIN/Employee No.</div>
            <div class="font-bold text-slate-800">${esc(v.tin_employee_no) || '—'}</div>
        </div>
    </div>
    <div class="bg-slate-50 rounded-xl p-4 border border-slate-200">
        <div class="text-xs text-slate-500 font-semibold mb-1">Particulars</div>
        <div class="text-slate-800">${esc(v.particulars)}</div>
    </div>
    <div class="rounded-xl p-4 border" style="background: var(--accent-soft); border-color: #a7d8cf;">
        <div class="text-xs text-slate-500 font-semibold mb-1">Amount</div>
        <div class="text-3xl font-bold" style="color: var(--primary-dark);">₱${(parseFloat(v.net_amount)||0).toFixed(2)}</div>
    </div>
    ${checkStepHtml ? `<div class="pt-1">${checkStepHtml}</div>` : ''}
    <div class="flex gap-2 pt-2">
        <button onclick="previewDV(currentVoucher)" class="btn btn-danger flex-1">
            <i class="fas fa-file-pdf"></i>
            Export PDF
        </button>
        ${v.dv_no ? `<button onclick="showQR('${escJsAttr(v.dv_no)}'); closeModal('detailModal');" class="btn btn-primary flex-1">
            <i class="fas fa-qrcode"></i>
            View QR
        </button>` : ''}
        ${IS_ADMIN ? `<button onclick="promptDelete(${v.id}); closeModal('detailModal');" class="btn btn-danger flex-1">
            <i class="fas fa-trash"></i>
            Delete
        </button>` : ''}
    </div>`;
    openModal('detailModal');
}

let remarksPending = null; // { id, type }

// Opens the Remarks modal for the Received/Released stage instead of marking
// the voucher immediately, so the remark is captured at the moment of action.
function promptRemarks(id, type) {
    remarksPending = { id, type };

    const isReceived = type === 'received';
    document.getElementById('remarksModalTitle').textContent = isReceived ? 'Mark as Received' : 'Mark as Released';
    document.getElementById('remarksModalSubtitle').textContent = isReceived
        ? 'Add an optional remark for the Receiving stage'
        : 'Add an optional remark for the Releasing stage';
    document.getElementById('remarksModalIcon').style.background = isReceived ? '#b45309' : '#0369a1';
    document.getElementById('remarksModalIconGlyph').className = `fas ${isReceived ? 'fa-inbox' : 'fa-paper-plane'} text-white text-2xl`;
    document.getElementById('remarksInput').value = '';
    document.getElementById('remarksVoucherDvNo').textContent = 'Loading…';
    document.getElementById('remarksVoucherPayee').textContent = '';

    openModal('remarksModal');
    document.getElementById('remarksInput').focus();

    fetch('?action=get&id=' + encodeURIComponent(id))
        .then(res => res.json())
        .then(v => {
            if (v.error) return;
            document.getElementById('remarksVoucherDvNo').textContent = 'DV No: ' + (v.dv_no || 'N/A');
            document.getElementById('remarksVoucherPayee').textContent = 'Payee: ' + v.payee;
        })
        .catch(() => {});
}

async function confirmRemarks() {
    if (!remarksPending) return;
    const { id, type } = remarksPending;
    const remarks = document.getElementById('remarksInput').value.trim();
    const action = type === 'received' ? 'mark_received' : 'mark_released';
    const btn = document.getElementById('remarksConfirmBtn');

    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Saving...';

    try {
        const r = await postJSON(action, { id, remarks });
        if (r.success) {
            closeModal('remarksModal');
            loadVouchers();
            toast(type === 'received' ? 'Voucher marked as received' : 'Voucher marked as released', 'success');
        } else {
            toast(r.error || 'Failed to update.', 'error');
        }
    } catch (e) {
        toast('Failed to update.', 'error');
    } finally {
        remarksPending = null;
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-check"></i> Confirm';
    }
}

async function markCheckReceived(id, silent) {
    const r = await postJSON('mark_check_received', { id });
    if (r.success) { if(!silent) viewVoucher(id); loadVouchers(); toast('Marked check as received', 'success'); } else { toast(r.error || 'Failed to update.', 'error'); }
}

async function markCheckReleased(id, silent) {
    const r = await postJSON('mark_check_released', { id });
    if (r.success) { if(!silent) viewVoucher(id); loadVouchers(); toast('Marked check as released', 'success'); } else { toast(r.error || 'Failed to update.', 'error'); }
}

// Works even when the voucher has no DV No. — identification is by id (primary key).
function promptDelete(id) {
    voucherToDelete = id;
    fetch('?action=get&id=' + encodeURIComponent(id))
        .then(res => res.json())
        .then(v => {
            if(v.error) { toast(v.error, 'error'); return; }
            document.getElementById('deleteVoucherDvNo').textContent = 'DV No: ' + (v.dv_no || 'N/A');
            document.getElementById('deleteVoucherPayee').textContent = 'Payee: ' + v.payee;
            document.getElementById('deleteVoucherAmount').textContent = 'Amount: ₱' + (parseFloat(v.net_amount)||0).toFixed(2);
            closeModal('detailModal');
            openModal('deleteConfirmModal');
        });
}

async function confirmDelete() {
    if(!voucherToDelete) {
        toast('No voucher selected for deletion', 'error');
        return;
    }

    try {
        const r = await postJSON('delete', { id: voucherToDelete });

        if(r.success) {
            closeModal('deleteConfirmModal');
            loadVouchers();
            voucherToDelete = null;
            toast('Voucher deleted', 'success');
        } else {
            toast(r.error || 'Failed to delete voucher.', 'error');
        }
    } catch(e) {
        toast(e.message, 'error');
    }
}

function previewDV(v) {
    document.getElementById('pdfPreviewContent').innerHTML = buildDVHtml(v);
    const qrCorner = document.getElementById('pdfQrCorner');
    if (qrCorner && v.dv_no) {
        const isSaved = !!v.id;
        const qrUrl = isSaved ? voucherScanUrl(v.dv_no) : buildQuickRegisterUrlFromVoucher(v);
        new QRCode(qrCorner, { text: qrUrl, width: 58, height: 58, colorDark: '#000000', colorLight: '#ffffff', correctLevel: QRCode.CorrectLevel.H });
    }
    openModal('pdfPreviewModal');
}

/* Same quick-register link as buildQuickRegisterUrl(), but built from a
   voucher object instead of reading the Create DV form fields directly —
   used when exporting/printing a PDF for a voucher that hasn't been saved
   yet, so scanning the printed copy registers it (see the `register=1`
   handler at the top of this file). */
function buildQuickRegisterUrlFromVoucher(v) {
    const params = new URLSearchParams({
        register: '1',
        dv_no: v.dv_no || '',
        payee: v.payee || '',
        particulars: v.particulars || '',
        gross_amount: v.gross_amount || '0',
        less_tax: v.less_tax || '0',
        net_amount: v.net_amount || '0'
    });
    return getQrBaseUrl() + '?' + params.toString();
}

function buildDVHtml(v) {
    return `
    <div class="dv-page-frame"><div style="width: 210mm; padding: 0.25in 0.39in 0.2in 0.27in; font-family: 'Times New Roman', 'Tinos', Times, serif; font-size: 10pt; background: white; position: relative;" id="pdfContent">
<table class="dv-grid" style="width:193.236mm; border-collapse:collapse; table-layout:fixed; font-family:'Times New Roman','Tinos',Times,serif;">
<colgroup>
<col style="width:4.640mm">
<col style="width:4.162mm">
<col style="width:3.784mm">
<col style="width:2.018mm">
<col style="width:2.775mm">
<col style="width:3.153mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:6.713mm">
<col style="width:3.406mm">
<col style="width:3.153mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:8.451mm">
<col style="width:4.541mm">
<col style="width:3.153mm">
<col style="width:8.451mm">
<col style="width:3.784mm">
<col style="width:4.162mm">
<col style="width:3.153mm">
<col style="width:8.451mm">
<col style="width:4.036mm">
<col style="width:3.153mm">
<col style="width:4.289mm">
<col style="width:2.397mm">
</colgroup>
<tr style="height:10.5pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:2.25pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:27.0pt;">
<td style="border-top:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:9.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="3" colspan="27"><div style="position:relative; text-align:center; line-height:1.25;"><img src="${DA_PHILFIDA_LOGO}" alt="" style="position:absolute; left:2px; top:0; width:42px; height:auto;"><div style="font-weight:bold;">PHILIPPINE FIBER INDUSTRY DEVELOPMENT AUTHORITY</div><div>Rosvenil Subdivision, B. Aquino Avenue, Apitong Road, Tacloban City</div><div>Email: <span style="color:#0070C0; text-decoration:underline;">rotacloban@philfida.da.gov.ph</span> Website: <span style="color:#0070C0; text-decoration:underline;">www.philfida.da.gov.ph</span></div><div>Telephone Number: (053) 888-2428</div><img src="${SOCOTEC_LOGO}" alt="" style="position:absolute; right:2px; top:0; width:34px; height:auto;"></div></td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">Fund Cluster : </td>
</tr>
<tr style="height:15.0pt;">
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">${esc(v.fund_cluster)}</td>
</tr>
<tr style="height:15.0pt;">
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">Date : ${v.date ? formatDate(v.date) : "________"}</td>
</tr>
<tr style="height:15.0pt;">
<td style="border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:14.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="27"><div style="display:flex; align-items:center; justify-content:center; gap:10px;"><span>DISBURSEMENT&nbsp; VOUCHER</span><div id="pdfQrCorner" style="width:40px; height:40px;"></div></div></td>
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">DV No. : ${esc(v.dv_no) || "________"}</td>
</tr>
<tr style="height:6.0pt;">
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:9.75pt;">
<td style="border-top:2px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;font-size:8.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 2px;overflow:visible;white-space:nowrap" rowspan="3" colspan="6">Mode of Payment</td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="26"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-right:2px solid #000;padding:2px 6px;overflow:hidden" colspan="27">
<div style="display:flex;align-items:center;justify-content:center;gap:20px;flex-wrap:nowrap;">
<span style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;"><span style="display:inline-block;width:9px;height:9px;border:1px solid #000;text-align:center;line-height:8px;font-size:7.5pt;margin-right:4px;">${v.mode_of_payment === "MDS Check" ? "&#10003;" : ""}</span>MDS Check</span>
<span style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;"><span style="display:inline-block;width:9px;height:9px;border:1px solid #000;text-align:center;line-height:8px;font-size:7.5pt;margin-right:4px;">${v.mode_of_payment === "Commercial Check" ? "&#10003;" : ""}</span>Commercial Check</span>
<span style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;"><span style="display:inline-block;width:9px;height:9px;border:1px solid #000;text-align:center;line-height:8px;font-size:7.5pt;margin-right:4px;">${v.mode_of_payment === "ADA" ? "&#10003;" : ""}</span>ADA</span>
<span style="display:inline-flex;align-items:center;gap:3px;font-size:10.5pt;white-space:nowrap;"><span style="display:inline-block;width:9px;height:9px;border:1px solid #000;text-align:center;line-height:8px;font-size:7.5pt;margin-right:4px;">${v.mode_of_payment === "Others" ? "&#10003;" : ""}</span>Others (Please specify)</span>
</div>
</td>
</tr>
<tr style="height:14.25pt;">
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:top;padding:1px 3px;overflow:hidden">${esc(v.others_specify)}</td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.0pt;">
<td style="border-top:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap" rowspan="2" colspan="3">Payee</td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:11.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14">${esc(v.payee)}</td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9">TIN/Employee No.:</td>
<td style="border-top:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">ORS/BURS No.: </td>
</tr>
<tr style="height:10.5pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9">${esc(v.tin_employee_no)}</td>
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">${esc(v.ors_burs_no)}</td>
</tr>
<tr style="height:12.0pt;">
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Address</td>
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="29">${esc(v.address)}</td>
</tr>
<tr style="height:12.0pt;">
</tr>
<tr style="height:28.25pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="20">Particulars</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">Responsibility Center</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:9.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="3">MFO/PAP</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">Amount</td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="17"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">${esc(v.responsibility_center)}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">${esc(v.mfo_pap)}</td>
<td style="border-top:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6">${v.gross_amount ? Number(v.gross_amount).toFixed(2) : ""}</td>
</tr>
<tr style="height:18.0pt;">
<td style="border-left:2px solid #000;border-right:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:top;padding:1px 3px;overflow:hidden" rowspan="8" colspan="20">${esc(v.particulars)}</td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">Php</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">${v.net_amount ? Number(v.net_amount).toFixed(2) : ""}</td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"> </td>
<td style="border-left:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="6"></td>
</tr>
<tr style="height:16.5pt;">
<td style="border-left:2px solid #000;font-size:12.0pt;font-weight:bold;text-align:right;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="17">Amount Due . . .</td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">  </td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:12.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:3px double #000;border-left:1px solid #000;font-size:12.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">P</td>
<td style="border-top:1px solid #000;border-bottom:3px double #000;border-right:2px solid #000;font-size:12.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">${v.net_amount ? Number(v.net_amount).toFixed(2) : "0.00"}</td>
</tr>
<tr style="height:17.5pt;">
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">A.</td>
<td style="border-top:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="32"> Certified:  Expenses/Cash Advance necessary,  lawful and  incurred under my direct supervision.</td>
</tr>
<tr style="height:9.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">  </td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:30.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:0.5px solid #000;font-size:11.0pt;font-weight:bold;text-align:center;vertical-align:bottom;padding:1px 3px 0px 3px;overflow:hidden" colspan="16">${esc(v.certified_by_name)}${v.certified_by_designation ? ", " + esc(v.certified_by_designation) : ""}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.5pt;">
<td style="border-left:2px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden" colspan="31"></td>
<td style="border-right:2px solid #000;font-size:8.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:10.5pt;">
<td style="border-left:2px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="font-size:8.0pt;font-style:italic;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="31"> Printed Name and Signature of Supervisor</td>
<td style="border-right:2px solid #000;font-size:8.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:6.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden" colspan="13"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:19.0pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">B.</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap"> Accounting Entry:</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.75pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="18">Account Title</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">UACS Code</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">Debit</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="5">Credit</td>
</tr>
<tr style="height:6.0pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.75pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden">${esc(v.accounting_account_title)}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden">${esc(v.accounting_uacs_code)}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden">${v.accounting_debit ? Number(v.accounting_debit).toFixed(2) : ""}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden">${v.accounting_credit ? Number(v.accounting_credit).toFixed(2) : ""}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.75pt;">
<td style="border-bottom:2px solid #000;border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:16.0pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">C.</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">Certified:</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">D.</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="11">Approved for Payment</td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:6.5pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-left:2px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">${v.dvChkCash ? "&#10003;" : ""}</td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;"> Cash available</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="7" colspan="15"></td>
</tr>
<tr style="height:4.5pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="7"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">${v.dvChkDebitAccount ? "&#10003;" : ""}</td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;"> Subject to Authority to Debit Account (when applicable)</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:7.5pt;">
<td style="border-left:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="18"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden">${v.dvChkSupportingDocs ? "&#10003;" : ""}</td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;" colspan="2"> Supporting documents complete and amount claimed </td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:11.25pt;">
<td style="border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap;">proper</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:6.0pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:15.0pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Signature</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14"></td>
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Signature</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="11"></td>
</tr>
<tr style="height:14.0pt;">
</tr>
<tr style="height:15.0pt;">
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Printed Name</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14">${esc(v.section_c_name)}</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Printed Name</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:11.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="11">${esc(v.approved_by_name)}</td>
</tr>
<tr style="height:14.0pt;">
</tr>
<tr style="height:15.65pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">Position</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:9.0pt;font-style:italic;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="14">${esc(v.section_c_position)}</td>
<td style="border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4">Position</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:9.0pt;font-style:italic;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="11">${esc(v.approved_by_position)}</td>
</tr>
<tr style="height:9.0pt;">
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Date</td>
<td style="border-bottom:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="14">${v.section_c_date ? formatDate(v.section_c_date) : "" }</td>
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="4">Date</td>
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="11">${v.approved_by_date ? formatDate(v.approved_by_date) : "" }</td>
</tr>
<tr style="height:15.75pt;">
</tr>
<tr style="height:13.5pt;">
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">E. </td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">Receipt of Payment </td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-bottom:1px solid #000;border-right:1px solid #000;font-size:10.0pt;font-weight:bold;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:visible;white-space:nowrap">JEV  No.</td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="3">${esc(v.jev_no)}</td>
</tr>
<tr style="height:12.75pt;">
<td style="border-bottom:1px solid #000;border-left:2px solid #000;font-size:10.0pt;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="3">Check/   ADA No. :</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="9">${esc(v.check_ada_no)}</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="5">Date : ${v.receipt_date ? formatDate(v.receipt_date) : "________"}</td>
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="9">Bank Name &amp; Account Number: ${esc(v.bank_name_account) || "________"}</td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:14.0pt;">
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-bottom:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
</tr>
<tr style="height:12.75pt;">
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:8.0pt;text-align:center;vertical-align:middle;padding:1px 2px;overflow:hidden;white-space:nowrap" rowspan="2" colspan="4">Signature :</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="9">${esc(v.receipt_signature_name)}</td>
<td style="border-top:1px solid #000;border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="5">Date :</td>
<td style="border-top:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:9.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9">Printed Name: </td>
<td style="border-top:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden"></td>
<td style="border-top:1px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="4"></td>
</tr>
<tr style="height:14.25pt;">
<td style="border-bottom:1px solid #000;border-left:1px solid #000;border-right:1px solid #000;font-size:9.0pt;font-weight:bold;text-align:center;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="9"></td>
<td style="border-bottom:2px solid #000;border-right:2px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" rowspan="2" colspan="6"></td>
</tr>
<tr style="height:15.65pt;">
<td style="border-top:1px solid #000;border-bottom:2px solid #000;border-left:2px solid #000;border-right:1px solid #000;font-size:10.0pt;text-align:left;vertical-align:middle;padding:1px 3px;overflow:hidden" colspan="27">Official Receipt No. &amp; Date/Other Documents ${esc(v.official_receipt_no) || "________"}</td>
</tr>
<tr style="height:13.0pt;">
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="padding:1px 3px;overflow:hidden"></td>
<td style="border-top:2px solid #000;font-size:8.0pt;font-style:italic;text-align:right;vertical-align:top;padding:1px 3px;overflow:hidden" colspan="6">Revised: 08/2022</td>
</tr>
</table>
    </div></div>`;
}

async function exportPDF() {
    const element = document.getElementById('pdfContent');
    const dvNo = currentVoucher?.dv_no || 'Voucher_' + (currentVoucher?.id || 'DV');
    const filename = `Disbursement_Voucher_${dvNo}.pdf`;
    const btn = document.querySelector('#pdfPreviewModal button[onclick="exportPDF()"]');
    const originalBtnHtml = btn ? btn.innerHTML : null;
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Preparing...'; }

    // Wait for the DV sheet's fonts (Times New Roman / Tinos fallback) to
    // actually finish loading before capturing anything below. Google Fonts
    // loads with font-display:swap, so right after previewDV() renders the
    // sheet the browser may still be showing it in a temporary fallback
    // font, which would get captured into the PDF instead of the real one.
    if (document.fonts && document.fonts.ready) {
        try { await document.fonts.ready; } catch (e) { /* proceed with best effort */ }
    }
    // Undo any leftover shrink from a previous export/Ctrl+P pass so the
    // sheet is always captured at its true, natural size.
    element.style.zoom = 1;
    element.style.transform = 'none';

    try {
        // IMPORTANT: this deliberately does NOT end with the usual
        // `html2pdf().set(...).from(element).save()` one-liner. That default
        // path always fails to keep a voucher taller than one A4 page on a
        // single page, no matter how much the content is shrunk beforehand,
        // because of how html2pdf.js's own toPdf() step works (confirmed
        // against its source): it takes the captured canvas, stretches it to
        // fill the FULL page width, and slices whatever doesn't fit onto
        // extra pages based on `canvas.height / (canvas.width * pageAspect)`.
        // That's a function of the canvas's aspect ratio only — shrinking
        // the source element with CSS `zoom` (or `transform: scale`) shrinks
        // width and height by the same factor, which leaves the aspect
        // ratio — and therefore the page count — exactly unchanged. That's
        // why the voucher kept spilling onto (or getting cut off across) a
        // second page even though a shrink was already being applied.
        //
        // Fix: let html2pdf.js capture the canvas and create the jsPDF
        // document as usual (so we don't have to worry about whether
        // html2canvas/jsPDF are separately available as globals), but once
        // it's done, discard whatever it drew and place the ORIGINAL,
        // full-height canvas onto a single page ourselves — scaled down
        // (preserving its proportions) to fit within BOTH the page's
        // printable width and height at once, like an image "contain" fit.
        // That guarantees one page no matter how tall the voucher is.
        await html2pdf()
            .set({
                filename,
                image: { type: 'jpeg', quality: 0.98 },
                html2canvas: { scale: 2, useCORS: true },
                jsPDF: { unit: 'in', format: [8.2677, 11.6929], orientation: 'portrait' }, // A4: 210mm x 297mm
                margin: 0,
                // Disabled: with mode:'avoid-all' this plugin inserts blank
                // spacer <div>s into the (off-screen) cloned copy of the
                // sheet to keep elements from crossing the page-height
                // boundary it assumes will be sliced at — a boundary that
                // no longer matters once we discard the sliced output below.
                // Left enabled, those spacers would just add pointless gaps
                // to the captured canvas.
                pagebreak: { mode: [] }
            })
            .from(element)
            .toCanvas()
            .toPdf()
            .then(function () {
                const pdf = this.prop.pdf;
                const canvas = this.prop.canvas;

                // Drop every page but the first — this is the sliced,
                // multi-page output described above, about to be replaced.
                while (pdf.internal.getNumberOfPages() > 1) {
                    pdf.deletePage(pdf.internal.getNumberOfPages());
                }
                pdf.setPage(1);
                const pageWidth = pdf.internal.pageSize.getWidth();
                const pageHeight = pdf.internal.pageSize.getHeight();
                pdf.setFillColor(255, 255, 255);
                pdf.rect(0, 0, pageWidth, pageHeight, 'F');

                // Margin: Excel's "Narrow" preset (jsPDF unit is 'in') —
                // Top/Bottom 0.75in, Left/Right 0.25in. (Narrow's 0.3in
                // Header/Footer offset is moot here: no separate header or
                // footer text is drawn, so the Top/Bottom margin alone
                // already keeps that space clear.)
                const marginTop = 0.75;
                const marginBottom = 0.75;
                const marginLeft = 0.25;
                const marginRight = 0.25;
                const areaWidth = pageWidth - marginLeft - marginRight;
                const areaHeight = pageHeight - marginTop - marginBottom;

                // Stretch the canvas to exactly fill the margin box on both
                // axes (matches the native-print fit below), so the voucher
                // fills the page edge-to-edge instead of leaving blank space
                // on whichever side the canvas's own aspect ratio didn't
                // need as much shrinking.
                const imgWidth = areaWidth;
                const imgHeight = areaHeight;
                const x = marginLeft;
                const y = marginTop;
                const imgData = canvas.toDataURL('image/jpeg', 0.98);
                pdf.addImage(imgData, 'JPEG', x, y, imgWidth, imgHeight);

                pdf.save(filename);
            });
    } catch (e) {
        console.error('PDF export failed:', e);
        toast('Could not generate the PDF. Please try again.', 'error');
    } finally {
        element.style.zoom = 1;
        element.style.transform = 'none';
        if (btn) { btn.disabled = false; btn.innerHTML = originalBtnHtml; }
    }
}

function handleSearch() {
    clearTimeout(searchTimeout);
    searchTimeout = setTimeout(loadVouchers, 300);
}

function clearSearch() {
    document.getElementById('searchInput').value = '';
    document.getElementById('clearSearchBtn').classList.add('hidden');
    const hint = document.getElementById('searchKbdHint');
    if (hint) hint.style.display = '';
    loadVouchers();
}

function openScanner() {
    openModal('scannerModal');
    setTimeout(startScanner, 300);
}

function closeScanner() {
    if(html5QrCode && html5QrCode.isScanning) {
        html5QrCode.stop().then(() => html5QrCode.clear()).catch(() => {});
    }
    closeModal('scannerModal');
}

function extractDvFromScan(text) {
    try {
        const url = new URL(text);
        const dv = url.searchParams.get('dv');
        if (dv) return dv;
    } catch (e) { /* not a URL — treat as a plain DV No. */ }
    return text;
}

function isQuickRegisterUrl(text) {
    try {
        const url = new URL(text);
        return url.searchParams.get('register') === '1';
    } catch (e) { return false; }
}

/* Handles a quick-register QR (the one shown on the Create DV form) when
   caught by the in-app scanner — same registration as the server-side
   `register=1` endpoint, just without leaving the page. */
async function registerFromScannedUrl(text) {
    const p = new URL(text).searchParams;
    const dvNo = p.get('dv_no') || '';
    const data = {
        dv_no: dvNo,
        payee: p.get('payee') || '',
        particulars: p.get('particulars') || '',
        gross_amount: parseFloat(p.get('gross_amount')) || 0,
        less_tax: parseFloat(p.get('less_tax')) || 0,
        net_amount: parseFloat(p.get('net_amount')) || 0,
        created_by: 'Clerk',
        date: new Date().toISOString().split('T')[0] // stamp the scan moment, same as the server-side register=1 handler
    };
    try {
        const r = await postJSON('create', data);
        if (r.success) {
            toast(`Voucher ${dvNo || '#' + r.id} registered`, 'success');
            loadVouchers();
            viewVoucher(dvNo || r.id);
        } else {
            toast(r.error || 'Could not register this voucher.', 'error');
        }
    } catch (e) {
        toast('Could not register this voucher.', 'error');
    }
}

function startScanner() {
    if(html5QrCode && html5QrCode.isScanning) return;
    html5QrCode = new Html5Qrcode("qr-reader");
    html5QrCode.start(
        { facingMode: "environment" },
        { fps: 10, qrbox: { width: 250, height: 250 } },
        (t) => {
            closeScanner();
            if (isQuickRegisterUrl(t)) {
                registerFromScannedUrl(t);
            } else {
                viewVoucher(extractDvFromScan(t));
            }
        },
        () => {}
    ).catch(() => {
        document.getElementById('qr-reader').innerHTML = '<div class="p-6 text-center text-sm text-slate-500">Camera unavailable.</div>';
    });
}

function lookupManual() {
    const dv = document.getElementById('manualDv').value.trim();
    if(!dv) { toast('Enter a DV No. to look up', 'error'); return; }
    closeScanner();
    viewVoucher(dv);
}

function populateYearFilter() {
    const sel = document.getElementById('yearFilter');
    const currentYear = new Date().getFullYear();
    const startYear = 2025;
    const endYear = currentYear + 2; // a couple years ahead for future-dated vouchers
    for (let y = startYear; y <= endYear; y++) {
        const opt = document.createElement('option');
        opt.value = y;
        opt.textContent = y;
        if (y === currentYear) opt.selected = false;
        sel.appendChild(opt);
    }
}

/* ===== Modern UI helpers: toasts, count-up, micro-interactions ===== */
function toast(message, type = 'info') {
    const stack = document.getElementById('toastStack');
    if (!stack) { return; }
    const icons = { success: 'fa-circle-check', error: 'fa-circle-exclamation', info: 'fa-circle-info' };
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.innerHTML = `<i class="fas ${icons[type] || icons.info}"></i><span>${message}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
        el.classList.add('leaving');
        setTimeout(() => el.remove(), 260);
    }, 3400);
}

function animateCountUp() {
    document.querySelectorAll('.count-up').forEach(el => {
        const target = parseInt(el.getAttribute('data-value'), 10) || 0;
        const duration = 900;
        const start = performance.now();
        function tick(now) {
            const progress = Math.min((now - start) / duration, 1);
            const eased = 1 - Math.pow(1 - progress, 3);
            el.textContent = Math.round(eased * target);
            if (progress < 1) requestAnimationFrame(tick);
            else el.textContent = target;
        }
        requestAnimationFrame(tick);
    });
}

function spinRefresh(btn) {
    const icon = document.getElementById('refreshIcon');
    if (icon) {
        icon.style.transition = 'transform 0.5s ease';
        icon.style.transform = 'rotate(360deg)';
        setTimeout(() => { icon.style.transition = 'none'; icon.style.transform = 'rotate(0deg)'; }, 520);
    }
    loadVouchers();
}

// Warm the DV form's fallback font (Tinos) as soon as the page loads, so
// it's already cached and applied long before anyone opens Create DV,
// previews, prints, or exports a voucher — see the document.fonts.ready
// wait in exportPDF() for why this timing matters.
if (document.fonts && document.fonts.load) {
    ['400 10pt Tinos', '700 10pt Tinos', 'italic 400 10pt Tinos', 'italic 700 10pt Tinos'].forEach(f => {
        document.fonts.load(f).catch(() => {});
    });
}

animateCountUp();
populateYearFilter();
loadVouchers();

const todayEl = document.getElementById('todayDate');
if (todayEl) {
    todayEl.textContent = new Date().toLocaleDateString('en-PH', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' });
}

/* Floating scroll-to-top button — fades in once the page has scrolled a bit */
const scrollTopBtn = document.getElementById('scrollTopBtn');
if (scrollTopBtn) {
    window.addEventListener('scroll', () => {
        scrollTopBtn.classList.toggle('visible', window.scrollY > 420);
    }, { passive: true });
}

/* Keyboard shortcut: "/" jumps straight to search, from anywhere on the page */
document.addEventListener('keydown', (e) => {
    if (e.key !== '/') return;
    const tag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
    const isTyping = tag === 'input' || tag === 'textarea' || (document.activeElement && document.activeElement.isContentEditable);
    if (isTyping) return;
    e.preventDefault();
    const el = document.getElementById('searchInput');
    if (el) { el.focus(); el.select(); }
});

// Native Ctrl+P fallback: scales #pdfContent's width and height
// independently (via transform, not a single uniform zoom) so it fills the
// print margin box exactly on both axes, right before the print dialog
// captures the page. #pdfContent is position:absolute, so this is purely
// visual and doesn't affect surrounding layout; undone afterward so the
// on-screen Preview isn't affected.
function fitPdfContentToPage() {
    const el = document.getElementById('pdfContent');
    if (!el) return;
    el.style.zoom = 1;
    el.style.transform = 'none';
    const PX_PER_MM = 96 / 25.4;
    // Printable area: A4 minus the same Excel "Narrow" margin set on #pdfContent above (0.25in=6.35mm left/right, 0.75in=19.05mm top/bottom).
    const printableWidthPx = (210 - 6.35 - 6.35) * PX_PER_MM;
    const printableHeightPx = (297 - 19.05 - 19.05) * PX_PER_MM;
    const scaleX = printableWidthPx / el.scrollWidth;
    const scaleY = printableHeightPx / el.scrollHeight;
    el.style.transformOrigin = 'top left';
    el.style.transform = `scale(${scaleX}, ${scaleY})`;
}
window.addEventListener('beforeprint', fitPdfContentToPage);
window.addEventListener('afterprint', () => {
    const el = document.getElementById('pdfContent');
    if (el) { el.style.zoom = 1; el.style.transform = 'none'; }
});

// If this page was opened by scanning a voucher's QR code (a link like
// ?dv=DV-2026-0001), automatically pull that voucher up on load.
const scannedDv = new URLSearchParams(window.location.search).get('dv');
if (scannedDv) {
    viewVoucher(scannedDv);
}

// If this page was reached via the Create-DV "scan to register instantly"
// QR — that link hits ?register=1 directly (see the PHP handler at the top
// of this file), which redirects back here with ?registered=<DV No.>.
const registeredRef = new URLSearchParams(window.location.search).get('registered');
if (registeredRef) {
    window.history.replaceState({}, '', window.location.pathname);
    toast(`Voucher ${registeredRef} registered via QR scan`, 'success');
    loadVouchers();
    viewVoucher(registeredRef);
}
const registerError = new URLSearchParams(window.location.search).get('register_error');
if (registerError) {
    window.history.replaceState({}, '', window.location.pathname);
    toast(registerError, 'error');
}
</script>
</body>
</html>