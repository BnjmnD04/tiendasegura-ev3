# Genera un archivo .env con secretos aleatorios (se ejecuta en la etapa "Preparar entorno" del pipeline).
# Los valores NO se imprimen en el log. Quedan en el workspace de Jenkins: .env
$ErrorActionPreference = 'Stop'

function Nuevo-Secreto([int]$bytes) {
    $b = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b)
    $rng.Dispose()
    return ([Convert]::ToBase64String($b)).Replace('+', 'A').Replace('/', 'B').Replace('=', '')
}

$appFile = $env:APP_FILE
if (-not $appFile) { $appFile = 'app.py' }

$lineas = @(
    "SECRET_KEY=$(Nuevo-Secreto 32)",
    "ADMIN_USER=admin",
    "ADMIN_PASS=$(Nuevo-Secreto 18)",
    "JPEREZ_PASS=$(Nuevo-Secreto 18)",
    "MGONZALEZ_PASS=$(Nuevo-Secreto 18)",
    "API_KEY_PAGOS=",
    "GRAFANA_USER=admin",
    "GRAFANA_PASS=$(Nuevo-Secreto 18)",
    "APP_FILE=$appFile"
)
Set-Content -Path '.env' -Value $lineas -Encoding ascii
Write-Output '.env generado con secretos aleatorios (no se muestran en el log).'
