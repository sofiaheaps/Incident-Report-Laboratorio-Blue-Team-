# 🛡️ Informe de incidente IR-LAB-001
## Persistencia en clave `Run` y borrado de logs en un endpoint Windows

| Campo | Valor |
|---|---|
| ID | IR-LAB-001 |
| Naturaleza | **Escenario simulado, compuesto a partir de dos pruebas del laboratorio** (ver nota metodológica) |
| Detección | 23/11/2026, 20:47:13 (hora del dashboard de Wazuh) |
| Host afectado | `WIN10-LAB` (agente 002, 192.168.56.5) |
| Cuenta afectada | `windows` |
| Severidad | 🔴 **Alta** (justificación en §3.6) |
| Estado | 🟢 Cerrado (laboratorio) |
| Metodología | Estructura inspirada en NIST SP 800-61 (ciclo de vida de respuesta a incidentes) |
| Proyecto relacionado | Proyecto 1: Laboratorio SOC con Wazuh, Sysmon y Atomic Red Team (6 ciclos de detection engineering) |

> [!NOTE]
> **Nota metodológica.** Este informe presenta como un único incidente dos pruebas que en el laboratorio se ejecutaron en sesiones distintas: la persistencia (ciclo 4, el 22/11) y el borrado de logs (ciclo 6, el 23/11). Los hosts, horas, reglas y alertas son los reales del laboratorio. Lo que es narrativa: tratar las dos acciones como obra de un mismo actor y reconstruir el caso partiendo de la alerta de borrado. No hubo un equipo de respuesta real ni un entorno de producción.

---

## 📌 1. Resumen ejecutivo

Un actor con acceso a la cuenta `windows` del endpoint `WIN10-LAB` plantó persistencia con una entrada en `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` escrita desde PowerShell. Unas 26 horas después borró los logs de Seguridad y de Sysmon con `wevtutil cl` para ocultar su rastro.

- La **persistencia no generó ninguna alerta**. Sysmon registró el evento (ID 13, `ruleName: T1060,RunKey`), pero con el ruleset de serie de Wazuh solo coincidía una regla base de nivel 0, que no produce alertas.
- El **borrado de logs sí se detectó** (reglas 63103 y 63104), pero con **nivel 5**, bajo para una de las señales más graves de actividad de un atacante.
- Aunque los logs locales se borraron, **los eventos ya estaban en el manager de Wazuh**, lo que permitió reconstruir la persistencia desde la alerta de borrado.

Resultado: la persistencia se identifica y se documenta; se cierra una brecha de detección con una regla propia validada (100102) y se proponen tres mejoras más (§3.7).

---

## 🧰 2. Preparación: entorno y telemetría

| Componente | Detalle |
|---|---|
| Endpoint | Windows 10, `WIN10-LAB`, agente Wazuh (ID 002). Protección en tiempo real de Defender desactivada (solo en la VM de pruebas) |
| Telemetría | Sysmon con la configuración de SwiftOnSecurity, enviado al agente desde el canal `Microsoft-Windows-Sysmon/Operational`; logs de Windows |
| SIEM | Wazuh 4.14.10 (manager, indexer y dashboard) en la OVA oficial, 192.168.56.9 |
| Red | Laboratorio aislado, red «Solo anfitrión» de VirtualBox (192.168.56.0/24) |
| Retención off-host | Índice `wazuh-archives-*` (`logall_json` activado), que guarda todos los eventos, tengan alerta o no |
| Reglas relevantes | 92300 (base, nivel 0), 92302 (Run key vía `reg.exe`, nivel 6), 100102 (propia), 63103 y 63104 (borrado de logs) |

La preparación importa en este caso: **sin reenvío continuo de eventos a un sistema externo al host, el borrado local habría destruido la evidencia.**

---

## 🔎 3. Detección y análisis

### 🚨 3.1 Cómo se detectó

El incidente se detecta a partir de dos alertas sobre `WIN10-LAB`:

| Hora | Regla | Nivel | Descripción | Evento origen |
|---|---|---|---|---|
| 23/11 20:47:13 | 63103 | 5 | The audit log was cleared | Security 1102 |
| 23/11 20:58:16 | 63104 | 5 | A Windows log file was cleared | System 104 |

Wazuh las etiqueta con la técnica padre T1070 (Defense Evasion), no con la subtécnica T1070.001.

> 🖼️ Evidencia: <img src="evidence/EV-03_wazuh-alerta-63103-security.png">  <img src="evidence/EV-04_wazuh-alerta-63104-sysmon.png">

### 🕵️ 3.2 Análisis

1. **Triage.** Dos borrados de log en el mismo host con 11 minutos de diferencia (Seguridad y después otro log) descartan un mantenimiento rutinario. Windows solo genera los eventos 1102 y 104 una vez limpiado el log, así que el borrado se ejecutó con éxito.
2. **Pivote hacia atrás.** El Sysmon local ya no tiene historial, pero el manager conserva la copia. Se consulta toda la actividad de persistencia del mismo agente en los últimos días en `wazuh-archives-*`:
   ```
   agent.name:"WIN10-LAB" and data.win.system.eventID:13 and data.win.eventdata.targetObject:*CurrentVersion\\Run*
   ```
3. **Hallazgo.** El 22/11 a las 18:35:28 hay un evento Sysmon ID 13 en el que `powershell.exe` escribe un valor en la clave Run apuntando a `C:\Path\Test3.exe`, con `ruleName: T1060,RunKey`.
4. **Comprobación de alertas.** En `wazuh-alerts-*` no hay ninguna alerta para ese evento. Solo coincidió la regla base 92300, de nivel 0, invisible en el dashboard.
5. **Alcance.** `WIN10-LAB` es el único endpoint monitorizado del laboratorio, por lo que no hay otros hosts que revisar.

> 🖼️ Evidencia: <img src="evidence/EV-01_wazuh-archives-sysmon13-runkey.png">

### 🕒 3.3 Cronología reconstruida

Orden de los hechos (no el orden de descubrimiento). Horas del dashboard.

| # | Hora | Fuente | Evento | Evidencia |
|---|---|---|---|---|
| 1 | 22/11 18:35:28 | Sysmon ID 13 | `powershell.exe` crea el valor Run `TestPS3` → `C:\Path\Test3.exe` (`ruleName: T1060,RunKey`) | EV-01 |
| 2 | 22/11 18:35:28 | Wazuh | 🔕 **Sin alerta** (solo regla base 92300, nivel 0) | EV-01 |
| 3 | 23/11 20:47:13 | Windows Security 1102 | Borrado del log de Seguridad (`wevtutil cl Security`) | EV-03 |
| 4 | 23/11 20:47:13 | Wazuh | 🚨 Alerta 63103, nivel 5 | EV-03 |
| 5 | 23/11 20:58:16 | Windows System 104 | Borrado del log de Sysmon (`wevtutil cl "Microsoft-Windows-Sysmon/Operational"`) | EV-04 |
| 6 | 23/11 20:58:16 | Wazuh | 🚨 Alerta 63104, nivel 5 | EV-04 |

Tiempo entre la persistencia y el primer borrado: **26 h 11 min**. Entre los dos borrados: **11 min**.

### 🧭 3.4 Mapeo MITRE ATT&CK

| Táctica | Técnica | Observable |
|---|---|---|
| Persistence | T1547.001 Registry Run Keys / Startup Folder | Sysmon ID 13 sobre `...\CurrentVersion\Run`; alerta 100102 etiquetada T1547.001 |
| Defense Evasion | T1070.001 Clear Windows Event Logs | `wevtutil cl`; eventos 1102 y 104; alertas 63103 y 63104 (Wazuh las etiqueta T1070) |
| Execution (soporte) | T1059.001 PowerShell | `Image = powershell.exe` en el evento ID 13 |

El `ruleName` de Sysmon usa **T1060**, identificador antiguo que MITRE fusionó después en T1547.001.

### 🧾 3.5 Indicadores de compromiso (IOCs) y artefactos

| Tipo | Valor |
|---|---|
| Clave de registro | `HKU\<SID de la cuenta>\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\TestPS3` (Sysmon registra la ruta bajo `HKU`, no `HKCU`) |
| Valor | `C:\Path\Test3.exe` |
| Proceso escritor | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Comandos de borrado | `wevtutil cl Security`, `wevtutil cl "Microsoft-Windows-Sysmon/Operational"` |
| Eventos de Windows | 1102 (Security), 104 (System) |

### 💥 3.6 Impacto y severidad

- **Impacto confirmado:** persistencia en el perfil del usuario, que se ejecutaría en cada inicio de sesión, y pérdida de los logs locales de Seguridad y de Sysmon.
- 🔴 **Severidad: Alta.** Cada evento aislado puede parecer menor. Que un borrado de logs llegue 26 horas después de plantar persistencia indica intención deliberada de mantener el acceso y evadir la detección. **La combinación es lo que eleva la gravedad.**
### 🕳️ 3.7 Brechas de detección
 
| # | Brecha | Evidencia | Mejora |
|---|---|---|---|
| G1 | Run key escrita por PowerShell sin alerta. La regla de serie 92302 solo cubre `reg.exe` | EV-01 | Regla propia **100102** (nivel 6, T1547.001). ✅ Validada en el laboratorio |
| G2 | Borrado de logs con nivel 5 y sin contexto del proceso | EV-03, EV-04 | Subir la severidad a 12 con una regla hija (Anexo A). 🟡 Propuesta no implementada |
| G3 | No hay documentada ninguna alerta sobre el proceso que borra los logs: solo saltan 63103 y 63104, basadas en el evento de Windows | — | Regla sobre Sysmon ID 1 para `wevtutil cl` (Anexo A). 🟡 Propuesta no implementada |
| G4 | Los dos eventos están separados 26 h; ninguna alerta los une | Cronología | Playbook de triage: ante 63103/63104, consultar la persistencia del mismo host en `wazuh-archives-*` de los últimos días |
 
Para G2 sirve de contraste otra alerta del laboratorio: la regla 92213 (nivel 15) saltaba en cada inicio normal de PowerShell, mientras que el borrado de logs quedaba en nivel 5.
 
---
 
## 🔒 4. Contención
 
> [!IMPORTANT]
> En el laboratorio se ejecutó la limpieza del valor Run (paso 1 de la erradicación). El resto de pasos de contención, erradicación y recuperación son el procedimiento recomendado: no hubo contención real sobre sistemas de producción.
 
1. **Aislar el host:** desconectar el adaptador de red de la VM (equivalente a aislamiento por EDR).
2. **Preservar evidencia antes de tocar nada:** exportar los logs que sobreviven (`wevtutil epl`), conservar los índices de Wazuh (`wazuh-archives-*` incluido) y capturar pantallas en `evidence/`.
3. **Contener la cuenta:** cerrar sesión y restablecer credenciales de la cuenta `windows`.
   
## 🧹 5. Erradicación
 
1. Eliminar el valor malicioso de la clave Run (Anexo B). ✅ Ejecutado en el laboratorio después de la detección: el valor seguía en el equipo hasta entonces.
2. Localizar y eliminar el archivo `C:\Path\Test3.exe` si existe, y buscar copias en otras ubicaciones.
3. Revisar otras ubicaciones de persistencia: `HKLM\...\Run`, `RunOnce`, carpeta Startup y tareas programadas. El Proyecto 1 solo probó `HKCU\...\Run`.
4. Confirmar con una nueva consulta en Wazuh que el valor ya no aparece.
## ♻️ 6. Recuperación
 
1. Reconectar el host tras validar que no quedan artefactos.
2. Comprobar que el agente de Wazuh y Sysmon vuelven a registrar eventos después del borrado.
3. **Validación de detección.** Se repitió la escritura de la Run key por PowerShell y la regla 100102 se disparó (nivel 6, T1547.001, 22/11 18:57:29). En el laboratorio esta validación se hizo el 22/11, antes del borrado de logs, y aquí se presenta como acción de mejora derivada del análisis.
4. Recomendado: mantener monitorización reforzada del host durante un periodo tras el incidente. No se aplicó en el laboratorio.
> 🖼️ Evidencia: <img src="evidence/EV-02_wazuh-alerta-100102.png">
 
## 🎓 7. Lecciones aprendidas
 
1. 💾 **El reenvío de logs fuera del host fue decisivo.** El actor borró la evidencia local, pero no la del manager. Sin ella no se habría reconstruido la persistencia.
2. 📉 **Un nivel de alerta no es una prioridad.** 63103 y 63104 detectan el hecho, pero su nivel 5 puede enterrarlas en un SOC con volumen alto. La severidad debe reflejar el contexto, no solo el evento aislado.
3. 🕵️ **La persistencia silenciosa es la más peligrosa.** Sysmon ya identificaba el patrón (`T1060,RunKey`), pero Wazuh no lo convertía en alerta si el proceso escritor no encajaba en sus reglas hijas.
4. 🧩 **Las alertas sueltas cuentan una historia a medias.** El valor está en unir persistencia y borrado de logs en el mismo host, aunque los separen horas o días.
5. 🛡️ **La detección por evento de Windows resiste mejor que la basada en herramienta.** 63103 y 63104 saltan sea cual sea el método de borrado, mientras que 92302 se esquiva cambiando `reg.exe` por PowerShell.
6. 🚧 **Limitaciones del ejercicio:** un solo host y comandos lanzados a mano. La regla 100102 solo cubre PowerShell y la clave `HKCU\...\Run`; no se probó con HKLM, RunOnce, otras APIs de registro ni falsos positivos. Tampoco se probó si se puede evitar el evento 1102/104 (por ejemplo, deteniendo el servicio de registro de eventos).
---
 
## 🧪 Anexo A: reglas
 
**Regla implementada y validada (100102)**, en `/var/ossec/etc/rules/local_rules.xml`:
 
```xml
<group name="local,sysmon,registry,">
  <rule id="100102" level="6">
    <if_sid>92300</if_sid>
    <field name="win.eventdata.image" type="pcre2">(?i)(powershell|pwsh)\.exe</field>
    <description>Registry entry to be executed on next logon was modified using PowerShell</description>
    <mitre><id>T1547.001</id></mitre>
  </rule>
</group>
```
 
**Propuestas no implementadas** (validar con `wazuh-analysisd -t` y probar contra el ataque real; la sintaxis no basta para saber que la regla funciona):
 
```xml
<!-- G2: subir severidad del borrado de logs -->
<rule id="100110" level="12">
  <if_sid>63103,63104</if_sid>
  <description>Borrado de log de eventos de Windows (severidad elevada)</description>
  <mitre><id>T1070.001</id></mitre>
</rule>
 
<!-- G3: proceso que borra logs -->
<rule id="100111" level="10">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image" type="pcre2">(?i)\\wevtutil\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)\s(cl|clear-log)\s</field>
  <description>wevtutil ejecutado para borrar un log de eventos</description>
  <mitre><id>T1070.001</id></mitre>
</rule>
```
 
## 💻 Anexo B: comandos de verificación y limpieza (PowerShell)
 
```powershell
# Ver entradas actuales
Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
 
# Eliminar el valor malicioso
Remove-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'TestPS3'
 
# Otras ubicaciones de persistencia
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' }
```
 
## 🖼️ Anexo C: índice de evidencias
 
| ID | Archivo | Qué muestra |
|---|---|---|
| EV-01 | `evidence/EV-01_wazuh-archives-sysmon13-runkey.png` | Evento Sysmon ID 13 en `wazuh-archives-*` con `ruleName: T1060,RunKey` e `Image: powershell.exe` |
| EV-02 | `evidence/EV-02_wazuh-alerta-100102.png` | Regla 100102 disparando (nivel 6, T1547.001) |
| EV-03 | `evidence/EV-03_wazuh-alerta-63103-security.png` | Alerta 63103, nivel 5, evento 1102 |
| EV-04 | `evidence/EV-04_wazuh-alerta-63104-sysmon.png` | Alerta 63104, nivel 5, evento 104 |
