#!/usr/bin/env bash
# ============================================================
# ForensiX - Full Setup Script
# Digital Forensics Platform
# ============================================================
set -e

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { echo -e "${CYAN}[FORENSIX]${NC} $1"; }
ok()   { echo -e "${GREEN}[  OK  ]${NC} $1"; }
warn() { echo -e "${YELLOW}[ WARN ]${NC} $1"; }
fail() { echo -e "${RED}[ FAIL ]${NC} $1"; exit 1; }

echo ""
echo -e "${CYAN}╔══════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║        ForensiX Setup Script             ║${NC}"
echo -e "${CYAN}║     Digital Forensics Platform v1.0      ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════╝${NC}"
echo ""

# ── Check Python ─────────────────────────────────────────────
log "Checking Python 3.9+..."
if ! command -v python3 &>/dev/null; then fail "Python 3 not found. Install Python 3.9+"; fi
PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
log "Python version: $PY_VER"

# ── Check Node.js ─────────────────────────────────────────────
log "Checking Node.js 18+..."
if ! command -v node &>/dev/null; then fail "Node.js not found. Install Node.js 18+"; fi
NODE_VER=$(node --version)
log "Node version: $NODE_VER"

# ── Backend setup ─────────────────────────────────────────────
log "Setting up backend..."
cd backend

# Create virtual environment
if [ ! -d "venv" ]; then
  python3 -m venv venv
  ok "Virtual environment created"
fi

# Activate and install
source venv/bin/activate || source venv/Scripts/activate
log "Installing Python dependencies..."
pip install --upgrade pip -q
pip install -r requirements.txt -q
ok "Python dependencies installed"

# Create .env
if [ ! -f ".env" ]; then
cat > .env << 'ENVEOF'
APP_NAME=ForensiX
DEBUG=True
SECRET_KEY=forensix-change-this-secret-key-in-production-2024
DATABASE_URL=sqlite:///./forensix.db
UPLOAD_DIR=./uploads
REPORTS_DIR=./reports
LOG_LEVEL=INFO
ENVEOF
ok ".env created"
fi

# Create required directories
mkdir -p uploads/{disk_images,memory_dumps,pcap_files,evidence} reports logs yara_rules
ok "Directories created"

# Create sample YARA rules
cat > yara_rules/malware_basics.yar << 'YARAEOF'
rule SuspiciousPowerShell {
    meta:
        description = "Detects suspicious PowerShell patterns"
        severity = "high"
    strings:
        $encoded = "-EncodedCommand"
        $bypass = "-ExecutionPolicy Bypass"
        $download = "DownloadString"
        $iex = "IEX("
    condition:
        any of them
}

rule NetworkBackdoor {
    meta:
        description = "Detects network backdoor indicators"
        severity = "critical"
    strings:
        $netcat = "nc.exe"
        $revshell = "-e cmd.exe"
        $listen = "-l -p"
    condition:
        2 of them
}

rule RansomwareIndicator {
    meta:
        description = "Ransomware behavioral indicators"
        severity = "critical"
    strings:
        $ransom = ".locked" nocase
        $bitcoin = "bitcoin" nocase
        $encrypt = "AesManaged"
    condition:
        2 of them
}
YARAEOF
ok "YARA rules created"

deactivate
cd ..

# ── Frontend setup ─────────────────────────────────────────────
log "Setting up frontend..."
cd frontend

if [ ! -d "node_modules" ]; then
  log "Installing npm dependencies (this may take a minute)..."
  npm install --silent
  ok "npm dependencies installed"
else
  ok "node_modules already exists"
fi

cd ..

# ── Done ───────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║          Setup Complete! 🎉               ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${CYAN}To start ForensiX:${NC}"
echo ""
echo -e "  ${YELLOW}Terminal 1 - Backend:${NC}"
echo -e "    cd backend"
echo -e "    source venv/bin/activate"
echo -e "    python main.py"
echo -e "    ${CYAN}→ API at http://localhost:8000${NC}"
echo -e "    ${CYAN}→ Docs at http://localhost:8000/docs${NC}"
echo ""
echo -e "  ${YELLOW}Terminal 2 - Frontend:${NC}"
echo -e "    cd frontend"
echo -e "    npm run dev"
echo -e "    ${CYAN}→ App at http://localhost:3000${NC}"
echo ""
echo -e "  ${YELLOW}Default Credentials:${NC}"
echo -e "    Admin:   ${GREEN}admin${NC} / Admin@12345"
echo -e "    Analyst: ${GREEN}analyst${NC} / Analyst@12345"
echo ""
