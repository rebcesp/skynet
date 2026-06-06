# Vuln Agent - Bug Bounty Agent 🤖

Agente autónomo de bug bounty que utiliza LLM local (Ollama) para orquestar herramientas de pentesting, analizar resultados con IA, y notificar hallazgos via Telegram.

## 🏗️ Arquitectura

```
┌─────────────────────────────────────────────────────────┐
│                    CEREBRO (LLM Local)                  │
│  qwen2.5:32b — razona, prioriza, genera hipótesis      │
└────────┬───────────────────────────────────┬────────────┘
         │                                   │
┌────────▼────────┐                 ┌────────▼────────────┐
│  CAPA DE        │                 │  CAPA DE            │
│  RECONOCIMIENTO │                 │  EXPLOTACIÓN        │
│                 │                 │                     │
│ • subfinder     │                 │ • Lógica negocio    │
│ • httpx         │                 │ • IDOR hunting      │
│ • waybackurls   │                 │ • Race conditions   │
│ • JS analysis   │                 │ • Auth bypasses     │
│ • gau           │                 │ • API abuse         │
│ • shodan API    │                 │ • GraphQL introspect│
└────────┬────────┘                 └────────┬────────────┘
         │                                   │
┌────────▼───────────────────────────────────▼────────────┐
│              AGENTE DE ANÁLISIS INTELIGENTE             │
│  → Lee JS buscando endpoints hardcodeados               │
│  → Correlaciona parámetros con comportamientos          │
│  → Genera hipótesis de vulnerabilidades lógicas         │
│  → Prioriza por severidad esperada y dificultad         │
└─────────────────────────────┬───────────────────────────┘
                              │
                    ┌─────────▼──────────┐
                    │   TELEGRAM BOT     │
                    │  Notifica + Control│
                    └────────────────────┘
```

## 📋 Requisitos

### Hardware (tu máquina)
- **GPU:** NVIDIA RTX 3090 - 24GB VRAM ✅
- **CPU:** AMD Ryzen 7 7800X3D ✅
- **RAM:** 32GB ✅
- **OS:** Windows 11 Pro + WSL2 Ubuntu ✅

### Software
- Python 3.11+
- Ollama + qwen2.5:32b
- Go (para herramientas de ProjectDiscovery)
- WSL2 Ubuntu

### Herramientas de Pentest (instaladas en WSL2)
- subfinder
- httpx
- nuclei
- nmap

## 🚀 Instalación

### 1. Preparar WSL2 (PowerShell como Admin)
```powershell
wsl --install -d Ubuntu
wsl --set-default-version 2
```

### 2. Instalar herramientas Go (dentro de WSL2)
```bash
# Actualizar e instalar Go
sudo apt update && sudo apt install -y golang-go

# Instalar herramientas de ProjectDiscovery
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest

# Agregar a PATH
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.bashrc
source ~/.bashrc

# Actualizar templates de Nuclei
nuclei -update-templates
```

### 3. Instalar Ollama + Modelo (en Windows)
```powershell
# Descargar e instalar Ollama desde https://ollama.com
# Luego en terminal:
ollama pull qwen2.5:32b

# Verificar que corre en GPU
ollama run qwen2.5:32b "test"
```

### 4. Setup del Agente
```bash
# Clonar o crear proyecto
cd vuln-agent

# Crear entorno virtual
python -m venv .venv
.venv\Scripts\activate

# Instalar dependencias
pip install -r requirements.txt
```

### 5. Configurar Telegram Bot (opcional pero recomendado)

1. Hablar con [@BotFather](https://t.me/BotFather) en Telegram
2. Crear nuevo bot: `/newbot`
3. Copiar el token proporcionado
4. Enviar mensaje al bot y obtener tu chat ID:
   - Visitar: `https://api.telegram.org/bot<TU_TOKEN>/getUpdates`
   - Buscar `"chat":{"id":123456789` ← ese número es tu chat ID

5. Editar `.env`:
```env
TELEGRAM_BOT_TOKEN=tu_token_aqui
TELEGRAM_CHAT_ID=tu_chat_id_aqui
```

## ⚙️ Configuración

Editar `config.yaml`:

```yaml
model: "qwen2.5:32b"
require_approval: true

targets:
  - "http://localhost:8080"  # DVWA/Juice Shop para pruebas
  # - "example.com"          # Target real con autorización

scan_options:
  nmap_flags: "-sV -sC --script=vuln"
  nuclei_severity: ["critical", "high", "medium"]
  max_concurrent: 2

bugbounty:
  js_analysis_enabled: true
  logic_hunt_enabled: true
  max_js_files: 50

notifications:
  telegram: true
```

## 🎯 Uso

### Prueba local (DVWA/Juice Shop)
```bash
# Levantar DVWA local con Docker
docker run -d -p 8080:80 vulnerables/web-dvwa

# Ejecutar agente
python main.py --target http://localhost:8080 --program "DVWA Test"
```

### Target real (con autorización)
```bash
python main.py --target example.com --program "HackerOne Program" --scope "*.example.com"
```

### Modo continuo (sin aprobaciones)
```bash
python main.py --target example.com --program "Test" --no-approval
```

### Sin Telegram
```bash
python main.py --target example.com --program "Local Test" --no-telegram
```

## 📊 Fases del Agente

| Fase | Descripción | Output |
|------|-------------|--------|
| **recon** | Subfinder, Wayback, Shodan | Subdominios, URLs históricas |
| **crawl** | Crawler inteligente + LLM | Endpoints, modelo de app |
| **js_analysis** | Análisis de JS bundles | Secrets, endpoints ocultos |
| **logic_hunt** | Hipótesis de lógica de negocio | IDORs, race conditions |
| **reporting** | Reporte Markdown + JSON | `/reports/YYYY-MM-DD/` |

## 🛠️ Comandos de Telegram

| Comando | Acción |
|---------|--------|
| `/start` | Iniciar bot |
| `/status` | Estado del agente |
| `/pause` | Pausar ejecución |
| `/resume` | Reanudar |
| `/report` | Último reporte |
| `/findings` | Resumen de hallazgos |

## 📁 Estructura de Reportes

```
reports/
└── 2026-06-06_14-30-00/
    ├── session_data.json    # Datos completos
    └── report.md            # Resumen legible
```

## ⚠️ Consideraciones Éticas

Este agente debe usarse EXCLUSIVAMENTE en:
- ✅ Sistemas propios (tu red, tus VMs)
- ✅ Laboratorios de práctica: HackTheBox, TryHackMe, DVWA
- ✅ Entornos con **autorización escrita explícita**
- ✅ Programas de Bug Bounty dentro de su scope definido

El uso no autorizado en sistemas de terceros es **ilegal**.

## 🔧 Troubleshooting

### Ollama no usa GPU
```bash
# Verificar que detecta CUDA
ollama run qwen2.5:32b "hello"

# Si corre en CPU, reinstalar drivers NVIDIA o usar versión CPU:
ollama pull qwen2.5:14b  # Menos VRAM
```

### Herramientas no encontradas en WSL
```bash
# Verificar PATH
echo $PATH | grep go

# Si no está, agregar manualmente:
export PATH=$PATH:$HOME/go/bin
```

### Telegram no notifica
1. Verificar token en `.env`
2. Asegurarse de haber enviado `/start` al bot
3. Verificar chat ID es correcto

## 📈 Próximos Pasos

- [ ] Integrar sqlmap para SQLi
- [ ] Agregar módulo de subdomain enumeration
- [ ] Memoria persistente (SQLite)
- [ ] Dashboard web local
- [ ] Integración con CVE databases
- [ ] Exportar reportes en PDF

## 📝 Licencia

Proyecto personal - uso educativo y bug bounty ético únicamente.

---

**Vuln Agent** - Hecho con 💻 + 🧠 + 🤖 para bug bounty hunters
# skynet
