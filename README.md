# 🛡️ Incident Response: persistencia y borrado de logs en Windows
 
![Wazuh](https://img.shields.io/badge/SIEM-Wazuh-blue?logo=wazuh&logoColor=white)
![Sysmon](https://img.shields.io/badge/Telemetría-Sysmon-0078D6?logo=windows&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![NIST](https://img.shields.io/badge/Plantilla-NIST%20SP%20800--61-green)
![Entorno](https://img.shields.io/badge/Entorno-Laboratorio%20simulado-orange)
 
🔎 Informe de respuesta a incidentes y análisis forense sobre un escenario simulado: un actor planta persistencia en una clave `Run` y, 26 horas después, borra los logs de Seguridad y de Sysmon para ocultar su rastro. La investigación se hace con Wazuh y Sysmon.
 
> ⚠️ **Escenario simulado en laboratorio.** El caso compone dos pruebas del [Proyecto 1: Laboratorio SOC con Wazuh, Sysmon y Atomic Red Team](https://github.com/sofiaheaps/Laboratorio-Blue-Team-Wazuh-Sysmon-Atomic-Red-Team-MITRE-ATT-CK-/tree/main), ejecutadas en sesiones distintas (22 y 23 de noviembre de 2026) y presentadas aquí como un único incidente.
 
## 📄 Documento principal
 
👉 **[INCIDENT-REPORT.md](INCIDENT-REPORT.md)**: informe completo con cronología, análisis, IOCs, contención, erradicación, recuperación y lecciones aprendidas, siguiendo la estructura del ciclo de vida de NIST SP 800-61.
 
## 📌 Resumen
 
| | |
|---|---|
| **Qué pasó** | Persistencia vía `HKCU\...\Run` escrita desde PowerShell (T1547.001), seguida 26 h después del borrado de los logs de Seguridad y Sysmon con `wevtutil` (T1070.001) |
| **Cómo se detectó** | Alertas 63103 y 63104 de Wazuh, de nivel 5. La persistencia no generó alerta |
| **Qué salvó la investigación** | Los eventos ya estaban en el manager de Wazuh; el borrado local no destruyó la evidencia |
| **Severidad** | Alta, por la combinación de persistencia y evasión |
| **Resultado** | Persistencia identificada, una regla propia validada (100102) y tres mejoras de detección propuestas |
 
## 💡 Hallazgos clave
 
1. 🕵️ **La persistencia pasó sin alerta.** Sysmon registró el evento (ID 13, `T1060,RunKey`), pero la regla de serie 92302 solo cubre `reg.exe` y la base 92300 es de nivel 0. Se cubrió con la regla propia `100102`.
2. 📉 **El borrado de logs sí se detectó, pero con severidad baja.** Un nivel 5 puede quedar enterrado en un SOC con volumen alto; en el mismo laboratorio, una regla de nivel 15 saltaba en cada inicio normal de PowerShell.
3. ⏱️ **Los eventos estaban separados 26 horas.** Ninguna alerta los une; el hilo se reconstruye pivotando desde el borrado hacia atrás.
4. 📡 **El reenvío de logs fuera del host es defensa, no comodidad.**
## 🧭 Mapeo MITRE ATT&CK
 
| Táctica | Técnica |
|---|---|
| 🔁 Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) Registry Run Keys / Startup Folder |
| 🫥 Defense Evasion | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs |
| ⚡ Execution | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell |
 
## 🖼️ Evidencia
 
Capturas de Wazuh en [`evidence/`](evidence/):
 
| ID | Archivo | Qué muestra |
|---|---|---|
| EV-01 | [wazuh-archives-sysmon13-runkey](evidence/EV-01_wazuh-archives-sysmon13-runkey.png) | Evento Sysmon ID 13 en archives, sin alerta de serie |
| EV-02 | [wazuh-alerta-100102](evidence/EV-02_wazuh-alerta-100102.png) | Regla propia disparando |
| EV-03 | [wazuh-alerta-63103-security](evidence/EV-03_wazuh-alerta-63103-security.png) | Borrado del log de Seguridad |
| EV-04 | [wazuh-alerta-63104-sysmon](evidence/EV-04_wazuh-alerta-63104-sysmon.png) | Borrado del log de Sysmon |
 
## 📁 Estructura del repositorio
 
```
.
├── README.md
├── INCIDENT-REPORT.md
└── evidence/
    └── EV-0X_*.png
```
 
## 🎓 Qué demuestra este proyecto
 
- 🧩 Reconstrucción cronológica de un incidente a partir de telemetría de endpoint.
- 🔍 Triage y pivote de investigación partiendo de una alerta de baja severidad.
- 🛠️ Identificación de brechas de detección, con una regla propia validada y otras propuestas.
- 📝 Documentación de incidentes con una estructura estándar (NIST SP 800-61) y mapeo a MITRE ATT&CK.
## 🚧 Limitaciones
 
Un solo host, comandos lanzados a mano y un ejecutable inexistente. Las dos pruebas se ejecutaron en sesiones distintas y se unen solo a efectos narrativos. La regla 100102 solo cubre PowerShell y `HKCU\...\Run`; las reglas 100110 y 100111 del informe son propuestas sin implementar ni probar.
 
## 👤 Autor
 
`[COMPLETAR: nombre]` · [LinkedIn](`[COMPLETAR]`)
 
