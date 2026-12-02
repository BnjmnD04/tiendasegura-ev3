// Pipeline CI/CD de TiendaSegura (Jenkins instalado en Windows -> se usa "bat").
// Etapas: Checkout -> Preparar entorno -> Build -> Tests de seguridad -> SAST + dependencias
//         -> Deploy -> OWASP ZAP -> Monitorización -> reportes archivados.
// Requisitos: Docker Desktop en ejecución y plugins "Docker Pipeline", "HTML Publisher" y los sugeridos.
// Job: tipo "Pipeline" con "Pipeline script from SCM" apuntando al repositorio de GitHub.

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 60, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '10'))
    }

    parameters {
        choice(name: 'APP_FILE', choices: ['app.py', 'app_vulnerable.py'],
               description: 'Versión que se construye y despliega: app.py (corregida) o app_vulnerable.py (original, para el escaneo "antes")')
        choice(name: 'ZAP_SCAN', choices: ['baseline', 'full'],
               description: 'baseline = escaneo pasivo (rápido). full = spider + escaneo activo (detecta SQLi, XSS, etc.; tarda más)')
        booleanParam(name: 'BLOQUEAR_TESTS', defaultValue: true,
                     description: 'Si fallan los tests de seguridad, detener el pipeline. Desmarcar solo para analizar app_vulnerable.py')
        booleanParam(name: 'BLOQUEAR_ESCANEOS', defaultValue: false,
                     description: 'Si bandit, pip-audit o ZAP encuentran problemas, detener el pipeline (quality gate). Marcar cuando las dependencias ya estén actualizadas')
        booleanParam(name: 'LIMPIAR_AL_FINAL', defaultValue: false,
                     description: 'Bajar los contenedores al terminar (dejar desmarcado para tomar pantallazos de Grafana)')
    }

    environment {
        COMPOSE_PROJECT_NAME = 'tiendasegura'
        ZAP_IMAGE = 'ghcr.io/zaproxy/zaproxy:stable'
    }

    stages {

        stage('Checkout') {
            steps {
                checkout scm
                bat 'if not exist reports mkdir reports'
                script {
                    def commit = bat(returnStdout: true, script: '@git rev-parse --short HEAD').trim()
                    def mensaje = bat(returnStdout: true, script: '@git log -1 --pretty=%%s').trim()
                    def fecha = bat(returnStdout: true, script: '@echo %DATE% %TIME%').trim()
                    writeFile file: 'reports/trazabilidad.txt', text: """TiendaSegura - trazabilidad de la ejecución
Job: ${env.JOB_NAME}
Build: #${env.BUILD_NUMBER}
Fecha: ${fecha}
Commit: ${commit} - ${mensaje}
Versión de la app: ${params.APP_FILE}
Tipo de escaneo ZAP: ${params.ZAP_SCAN}
Tests bloqueantes: ${params.BLOQUEAR_TESTS} | Escaneos bloqueantes: ${params.BLOQUEAR_ESCANEOS}
"""
                }
            }
        }

        stage('Preparar entorno') {
            steps {
                // Genera .env con secretos aleatorios (no se imprimen en el log).
                bat 'powershell -NoProfile -ExecutionPolicy Bypass -File ci\\generar_env.ps1'
            }
        }

        stage('Build') {
            steps {
                bat 'docker version --format "Cliente {{.Client.Version}} - Servidor {{.Server.Version}}"'
                bat 'docker build --target runtime --build-arg APP_FILE=%APP_FILE% -t tiendasegura:%BUILD_NUMBER% -t tiendasegura:latest .'
            }
        }

        stage('Tests de seguridad (pytest)') {
            steps {
                bat 'docker build --target test --build-arg APP_FILE=%APP_FILE% -t tiendasegura-test:%BUILD_NUMBER% .'
                script {
                    bat(returnStatus: true, script: 'docker rm -f tests-%BUILD_NUMBER% >nul 2>&1')
                    int rc = bat(returnStatus: true,
                        script: 'docker run --name tests-%BUILD_NUMBER% tiendasegura-test:%BUILD_NUMBER% python -m pytest -q tests --junitxml=/tmp/junit.xml')
                    bat(returnStatus: true, script: 'docker cp tests-%BUILD_NUMBER%:/tmp/junit.xml reports\\junit.xml')
                    bat(returnStatus: true, script: 'docker rm -f tests-%BUILD_NUMBER% >nul 2>&1')
                    if (rc != 0) {
                        if (params.BLOQUEAR_TESTS) {
                            error('Fallaron los tests de seguridad (pytest). Revisa el log y reports/junit.xml.')
                        } else {
                            unstable('Fallaron tests de seguridad (modo análisis: el pipeline continúa).')
                        }
                    }
                }
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'reports/junit.xml' }
            }
        }

        stage('SAST (bandit) y dependencias (pip-audit)') {
            steps {
                bat 'docker build --target tools --build-arg APP_FILE=%APP_FILE% -t tiendasegura-tools:%BUILD_NUMBER% .'
                script {
                    bat(returnStatus: true, script: 'docker rm -f sec-%BUILD_NUMBER% >nul 2>&1')
                    bat 'docker run --name sec-%BUILD_NUMBER% tiendasegura-tools:%BUILD_NUMBER%'
                    bat 'docker cp sec-%BUILD_NUMBER%:/reports/. reports'
                    bat(returnStatus: true, script: 'docker rm -f sec-%BUILD_NUMBER% >nul 2>&1')
                    def resumen = readFile('reports/resumen.txt')
                    def banditOk = resumen.contains('bandit_exit=0')
                    def auditOk = resumen.contains('pip_audit_exit=0')
                    echo "bandit: ${banditOk ? 'sin hallazgos medios/altos' : 'CON hallazgos'} | pip-audit: ${auditOk ? 'sin vulnerabilidades conocidas' : 'CON vulnerabilidades'}"
                    if (!banditOk || !auditOk) {
                        def msg = "Hallazgos de seguridad: bandit=${banditOk ? 'OK' : 'con hallazgos'}, pip-audit=${auditOk ? 'OK' : 'con vulnerabilidades'} (ver reports/)"
                        if (params.BLOQUEAR_ESCANEOS) { error(msg) } else { unstable(msg) }
                    }
                }
            }
        }

        stage('Deploy') {
            steps {
                bat 'docker compose down --remove-orphans'
                bat 'docker compose up -d --build'
                // Espera a que la aplicación responda
                retry(15) {
                    sleep time: 4, unit: 'SECONDS'
                    bat 'curl -fsS http://localhost:5000/health'
                }
                bat 'docker compose ps'
            }
        }

        stage('OWASP ZAP') {
            steps {
                script {
                    bat(returnStatus: true, script: 'docker rm -f zap-%BUILD_NUMBER% >nul 2>&1')
                    bat 'docker pull %ZAP_IMAGE%'
                    // El script se copia al contenedor y se normalizan los saltos de línea (CRLF -> LF).
                    bat 'docker create --name zap-%BUILD_NUMBER% --user root --network tiendasegura_net %ZAP_IMAGE% sh -c "tr -d \'\\r\' < /zap/zap_scan.sh > /tmp/zap.sh && sh /tmp/zap.sh http://app:5000 %ZAP_SCAN%"'
                    bat 'docker cp ci\\zap_scan.sh zap-%BUILD_NUMBER%:/zap/zap_scan.sh'
                    bat 'docker start -a zap-%BUILD_NUMBER%'
                    bat(returnStatus: true, script: 'docker cp zap-%BUILD_NUMBER%:/zap/wrk/zap-report.html reports\\zap-report.html')
                    bat(returnStatus: true, script: 'docker cp zap-%BUILD_NUMBER%:/zap/wrk/zap-report.json reports\\zap-report.json')
                    bat(returnStatus: true, script: 'docker cp zap-%BUILD_NUMBER%:/zap/wrk/zap_exit.txt reports\\zap_exit.txt')
                    bat(returnStatus: true, script: 'docker rm -f zap-%BUILD_NUMBER% >nul 2>&1')

                    if (!fileExists('reports/zap-report.html')) {
                        error('ZAP no generó el reporte HTML. Revisa el log de la etapa.')
                    }
                    def codigo = fileExists('reports/zap_exit.txt') ? readFile('reports/zap_exit.txt').trim() : '?'
                    echo "Código de salida de ZAP: ${codigo} (0 = sin fallos, 1 = fallos, 2 = advertencias, 3 = error de ejecución)"
                    if (codigo != '0') {
                        def msg = "OWASP ZAP reporta hallazgos (código ${codigo}). Revisa el reporte HTML."
                        if (params.BLOQUEAR_ESCANEOS) { error(msg) } else { unstable(msg) }
                    }
                }
            }
            post {
                always {
                    script {
                        try {
                            publishHTML([allowMissing: true, alwaysLinkToLastBuild: true, keepAll: true,
                                         reportDir: 'reports', reportFiles: 'zap-report.html',
                                         reportName: 'Reporte OWASP ZAP'])
                        } catch (err) {
                            echo "Plugin HTML Publisher no disponible: el reporte queda en los artefactos (${err})"
                        }
                    }
                }
            }
        }

        stage('Monitorización') {
            steps {
                bat 'curl -fsS http://localhost:9090/-/ready'
                bat 'curl -fsS http://localhost:3000/api/health'
                echo 'Aplicación:  http://localhost:5000   | Métricas: http://localhost:5000/metrics'
                echo 'Prometheus:  http://localhost:9090   | Alertas:  http://localhost:9090/alerts'
                echo 'Grafana:     http://localhost:3000   | Dashboard: TiendaSegura - Monitorización y seguridad'
                echo 'Usuario/clave de Grafana: ver GRAFANA_USER y GRAFANA_PASS en el archivo .env del workspace de Jenkins.'
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true
            bat(returnStatus: true, script: 'docker rm -f zap-%BUILD_NUMBER% tests-%BUILD_NUMBER% sec-%BUILD_NUMBER% >nul 2>&1')
            script {
                if (params.LIMPIAR_AL_FINAL) {
                    bat(returnStatus: true, script: 'docker compose down -v')
                }
            }
        }
        success { echo 'Pipeline completado: build, tests, análisis, despliegue, ZAP y monitorización OK.' }
        unstable { echo 'Pipeline completado con hallazgos de seguridad (revisa reports/ y el reporte ZAP).' }
        failure { echo 'Pipeline detenido: revisa la etapa que falló.' }
    }
}
