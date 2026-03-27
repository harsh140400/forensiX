# 🔬 ForensiX - Digital Forensics Platform

An advanced **Digital Forensics & Incident Response (DFIR) platform** designed for investigators, SOC teams, and cybersecurity professionals to analyze, investigate, and recover digital evidence efficiently.

---

## 🚀 Features

- 📂 **Evidence Management System**  
- 🧠 **Memory Forensics Analysis**  
- 🌐 **Network (PCAP) Analysis**  
- 📑 **Automated Report Generation**  
- 🔍 **File & Metadata Analysis**  
- ♻️ **Data Recovery Module**  
- 📊 **Case Management System**  
- 🔐 **Secure Authentication (Role-based)**  
- ⚡ **Real-time Updates via WebSockets**

---

## 🏗️ Tech Stack

**Backend:** Python 3.12, FastAPI  
**Frontend:** React, Vite, Tailwind CSS  
**Database:** SQLite  
**Other Tools:** YARA (optional), Volatility (optional)

---

## 📥 Quick Start

### 🔹 Clone Repository

```bash
git clone https://github.com/harsh140400/ForensiX.git
cd ForensiX
```

---

## ⚙️ Prerequisites

- Python 3.12  
- Node.js 18+  

---

## 🖥️ Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv

# Activate environment
# Windows:
venv\Scripts\activate

# Mac/Linux:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run server
python main.py
```

Backend: http://localhost:8000  
API Docs: http://localhost:8000/docs  

---

## 🎨 Frontend Setup

```bash
cd frontend

# Install dependencies
npm install

# Start development server
npm run dev
```

App: http://localhost:3000  

---

## 🔑 Default Credentials

| Role | Username | Password |
|------|---------|----------|
| Admin | `admin` | `Admin@12345` |
| Analyst | `analyst` | `Analyst@12345` |

---

## 📁 Project Structure

```
ForensiX/
├── backend/
│   ├── routers/
│   ├── models/
│   ├── services/
│   ├── uploads/
│   └── main.py
│
└── frontend/
    ├── src/
    ├── components/
    ├── pages/
    └── services/
```

---

## ⚠️ Important Notes

- YARA & Volatility are optional integrations  
- Platform includes built-in fallback analysis  
- To reset database:
delete backend/forensix.db

---

## 🔐 Security Notice

This tool is intended for educational purposes and authorized forensic investigations only.  
Unauthorized or illegal use is strictly prohibited.

---

## 👨‍💻 Author

Harsh Kaushal  
https://github.com/harsh140400  

---

## ⭐ Contributing

Contributions are welcome! Feel free to fork the repository and submit pull requests.
