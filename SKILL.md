---
name: vuln-agent
description: "Usar este skill para el proyecto de agente de búsqueda de vulnerabilidades local. Cubre: orquestación de agentes con LLM local (Ollama), ejecución de herramientas de pentest (nmap, nuclei, gobuster, ffuf, sqlmap), notificaciones por Telegram, control del agente via chatbot, generación de reportes, y configuración de modelos locales en GPU (RTX 3090). Activar cuando el usuario quiera: agregar nuevas herramientas de pentest al agente, modificar la lógica de orquestación, mejorar los prompts del LLM, ajustar el bot de Telegram, o expandir capacidades de scanning."
version: "1.0.0"
author: "Proyecto personal - vuln-agent"
hardware:
  gpu: "NVIDIA RTX 3090 - 24GB VRAM"
  cpu: "AMD Ryzen 7 7800X3D"
  ram: "32GB"
os: "Windows 11 Pro + WSL2 Ubuntu"
---

# Vuln Agent — Agente Local de Búsqueda de Vulnerabilidades

## Descripción del Proyecto

Sistema de agentes autónomos que usa un LLM local (via Ollama) para orquestar herramientas de pentesting, analizar resultados con IA, y enviar notificaciones por Telegram. El usuario controla el flujo desde un chatbot sin necesidad de estar frente a la PC.

## Arquitectura

```
Telegram Bot (control usuario)
        │
        ▼
Orquestador Python (orchestrator.py)
        │
   ┌────┴────┐
   ▼         ▼
LLM Local  Herramientas Pentest
(Ollama)   (nmap, nuclei, gobuster...)
qwen2.5:32b
```

## Stack Tecnológico

| Componente | Tecnología | Notas |
|---|---|---|
| LLM local | Ollama + qwen2.5:32b | Corre en GPU RTX 3090 |
| Orquestador | Python 3.11 + asyncio | |
| Bot Telegram | python-telegram-bot v20+ | |
| Recon | nmap | Via WSL2 o Windows |
| Vuln scan | Nuclei (ProjectDiscovery) | Templates actualizados |
| Dir enum | gobuster / ffuf | |
| Config | config.yaml | Targets, opciones |
| Secrets | .env | Tokens Telegram |

## Estructura de Archivos

```
vuln-agent/
├── main.py                  # Punto de entrada
├── orchestrator.py          # Orquestador principal
├── agents/
│   ├── recon_agent.py
│   ├── scan_agent.py
│   ├── vuln_agent.py
│   └── report_agent.py
├── tools/
│   ├── nmap_tool.py
│   ├── nuclei_tool.py
│   ├── gobuster_tool.py
│   └── base_tool.py         # Clase base para nuevas herramientas
├── telegram_bot/
│   └── bot.py
├── skills/
│   └── SKILL.md             # Este archivo
├── reports/                 # Reportes JSON + Markdown
├── logs/                    # Logs de sesiones
├── .env
└── config.yaml
```

## Configuración (config.yaml)

```yaml
model: "qwen2.5:32b"          # Modelo Ollama a usar
require_approval: true         # Confirmación Telegram entre fases

targets:
  - "192.168.1.0/24"           # Ejemplos - SOLO targets autorizados
  - "http://localhost:8080"

scan_options:
  nmap_flags: "-sV -sC -O --script=vuln"
  nuclei_severity: ["critical", "high", "medium"]
  max_concurrent: 2            # Agentes paralelos
  timeout_seconds: 3600        # 1 hora por target

notifications:
  telegram: true
  notify_on: ["finding", "phase_complete", "error"]
  report_format: "markdown"

agent:
  loop_interval_minutes: 30    # Intervalo entre ciclos
  max_retries: 3
  save_raw_output: true
```

## Prompts del Sistema LLM

### Prompt base del agente
```
Eres un experto en ciberseguridad y pentesting ético. Analizás resultados 
de herramientas de seguridad, identificás vulnerabilidades reales y priorizás 
por impacto. Respondés siempre en español técnico y estructurado con secciones 
claras: HALLAZGOS, SEVERIDAD, IMPACTO, SIGUIENTE PASO.
```

### Para análisis de nmap
```
Analizá este resultado de nmap. Identificá:
1. Puertos abiertos y servicios corriendo
2. Versiones de software con posibles CVEs conocidos
3. Configuraciones inseguras evidentes
4. Vectores de ataque recomendados para investigar
Priorizá por criticidad (Crítico/Alto/Medio/Bajo).
```

### Para análisis de nuclei
```
Analizá estos hallazgos de nuclei. Para cada finding:
1. Clasificá severidad (Crítico/Alto/Medio/Bajo/Info)
2. Explicá el impacto real si se explota
3. Indicá si es falso positivo probable
4. Sugerí verificación manual y próximo paso
```

## Comandos del Bot de Telegram

| Comando | Acción |
|---|---|
| `/status` | Estado actual del agente |
| `/pause` | Pausar el agente entre fases |
| `/resume` | Reanudar el agente |
| `/report` | Enviar último reporte generado |
| `/targets` | Ver lista de targets configurados |
| `/findings` | Resumen de hallazgos de la sesión |
| Botón ✅ Continuar | Aprobar siguiente fase |
| Botón ⏸️ Pausar | Pausar antes de continuar |

## Agregar una Nueva Herramienta

Para agregar una nueva herramienta de pentest al agente:

1. Crear `tools/nueva_herramienta_tool.py` heredando de `base_tool.py`
2. Implementar método `async def run(target: str) -> str`
3. Registrar en `orchestrator.py` en el método `run_phase()`
4. Agregar prompt de análisis específico en `PROMPTS` dict
5. Actualizar este SKILL.md con la nueva herramienta

```python
# Plantilla base para nueva herramienta
import asyncio
from tools.base_tool import BaseTool

class NuevaHerramientaTool(BaseTool):
    name = "nueva_herramienta"
    description = "Descripción de qué hace"
    
    async def run(self, target: str, **kwargs) -> str:
        cmd = f"nueva-herramienta {target} {kwargs.get('flags', '')}"
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        return stdout.decode()
```

## Modelos Ollama Recomendados (RTX 3090 24GB)

| Modelo | VRAM necesaria | Velocidad | Calidad |
|---|---|---|---|
| `qwen2.5:32b` | ~20GB | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |
| `qwen2.5:72b` | ~40GB (híbrido) | ⭐⭐ | ⭐⭐⭐⭐⭐ |
| `llama3.3:70b` | ~40GB (híbrido) | ⭐⭐ | ⭐⭐⭐⭐ |
| `qwen2.5:14b` | ~10GB | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐ |
| `deepseek-r1:32b` | ~20GB | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ |

> **Recomendado**: `qwen2.5:32b` — balance perfecto entre velocidad y calidad para análisis de seguridad.

## Formato de Reporte

Los reportes se guardan en `reports/` con formato:
```
reports/
  └── 2026-06-06/
        ├── target_192.168.1.1_recon.md
        ├── target_192.168.1.1_vulns.md
        ├── target_192.168.1.1_full.json
        └── session_summary.md
```

## Consideraciones Éticas y Legales

⚠️ **IMPORTANTE**: Este agente debe usarse EXCLUSIVAMENTE en:
- Sistemas propios (tu red, tus VMs, tu infraestructura)
- Laboratorios de práctica: HackTheBox, TryHackMe, VulnHub, DVWA
- Entornos con autorización escrita explícita del propietario
- Programas de Bug Bounty dentro de su scope definido

El uso no autorizado en sistemas de terceros es ilegal bajo la mayoría de legislaciones.

## Historial de Cambios

| Versión | Fecha | Cambios |
|---|---|---|
| 1.0.0 | 2026-06-06 | Versión inicial — nmap + nuclei + bot Telegram |

## Próximas Mejoras Planificadas

- [ ] Integrar sqlmap para detección de SQLi
- [ ] Agregar módulo de subdomain enumeration (subfinder, amass)  
- [ ] Memoria persistente de hallazgos entre sesiones (SQLite)
- [ ] Dashboard web local para visualizar findings
- [ ] Integración con CVE databases (NVD API)
- [ ] Exportar reportes en PDF
- [ ] Modo stealth con rate limiting configurable
