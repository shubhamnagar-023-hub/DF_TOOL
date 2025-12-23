# 🔍 DForensics Tool v3 - Disk Forensic Analysis System

**A production-grade, fully automated disk forensic analysis tool for law enforcement agencies**

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Forensics](https://img.shields.io/badge/Category-Digital%20Forensics-red)](https://github.com/)

## 🎯 Overview

DForensics Tool v3 is a comprehensive disk forensic analysis system that performs automated analysis of E01 and RAW disk images. Built using The Sleuth Kit (pytsk3/pyewf), it provides a professional GUI interface with dark/light themes for law enforcement investigators. Inspired by commercial tools like Magnet AXIOM and EnCase.

## 🚀 Key Features

### 🔍 Disk Image Analysis
- **E01/EWF Support** - Expert Witness Format via libewf
- **RAW/DD Support** - Raw disk images
- **Partition Detection** - Automatic partition table parsing
- **File System Support** - NTFS, FAT12/16/32, EXT2/3/4, exFAT

### 📂 Artifact Extraction
- Complete file system traversal
- **Deleted file detection and recovery** - Recover deleted files to disk
- Full metadata extraction (MAC times)
- File categorization and classification
- **File content preview** - Hex view, text view, and image preview

### 🔐 Advanced NTFS Features
- **Alternate Data Streams (ADS)** - Detect and extract hidden NTFS data streams
- **Hidden/System File Detection** - Identify hidden and system files
- **System file analysis** - Detect Windows and Linux system files

### 📋 File Metadata & Preview
- **Comprehensive metadata panel** - View all file properties
- **Hex viewer** - Raw binary content inspection
- **Text viewer** - Text file content preview
- **Image preview** - Built-in image viewer for common formats
- **File hash calculation** - MD5, SHA1, SHA256 for individual files

### 🛡️ CIA Triad Assessment
- **Confidentiality** - Access control and sensitive data exposure analysis
- **Integrity** - Timestamp anomalies and modification detection
- **Availability** - Deletion patterns and system file presence

### ⚔️ MITRE ATT&CK Integration
- Automatic technique mapping
- Threat indicator detection
- Tactic classification

### 📊 Reporting
- HTML forensic reports
- CSV file listings
- JSON export for integration
- Timeline generation

### 🎨 Professional Interface
- Dark/Light theme toggle
- Evidence navigator tree
- Tabbed analysis views
- Real-time progress tracking

## 🔧 Installation

### Quick Setup (Recommended)
Use the provided setup script to create a virtual environment and install all dependencies:

```bash
# Make setup script executable (Linux/macOS)
chmod +x setup.sh

# Run setup script
./setup.sh

# Activate the virtual environment
source venv/bin/activate  # Linux/macOS
# or
source venv/Scripts/activate  # Windows (Git Bash)

# Run the tool
python DForensics_Tool.py
```

### Manual Installation

#### Prerequisites (macOS)
```bash
# Install The Sleuth Kit and dependencies
brew install sleuthkit libewf

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```

#### Prerequisites (Ubuntu/Debian)
```bash
# Install system dependencies
sudo apt-get install sleuthkit libewf-dev python3-dev python3-venv

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```

#### Prerequisites (Windows)
1. Download The Sleuth Kit from https://www.sleuthkit.org/sleuthkit/download.php
2. Install Python 3.8+
3. Run:
```cmd
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## 💡 Usage

### GUI Mode (Default)
```bash
# Make sure virtual environment is activated first
source venv/bin/activate  # Linux/macOS

python DForensics_Tool.py
```

### Open specific image
```bash
python DForensics_Tool.py --image /path/to/image.e01
```

### CLI Mode
```bash
python DForensics_Tool.py --cli --image /path/to/image.e01
```

## 📸 Features

1. **Open Disk Image** - File → Open Disk Image (E01, RAW, DD)
2. **Enter Case Info** - Case ID, Name, Examiner
3. **Automatic Analysis** - Partitions, files, deleted files, CIA assessment
4. **View Results** - Overview, Files, Deleted, CIA, MITRE, Timeline tabs
5. **Export Reports** - HTML, CSV, JSON formats

## 📋 Forensic Metadata Extracted

| Field | Description |
|-------|-------------|
| **File Name** | Complete filename |
| **Path** | Full filesystem path |
| **Size** | File size in bytes |
| **Type** | File/Directory/Symlink |
| **Created** | Creation timestamp |
| **Modified** | Modification timestamp |
| **Accessed** | Access timestamp |
| **Deleted** | Deletion status |
| **Inode** | Inode/MFT entry number |
| **Category** | File type category |

## 🔒 Forensic Soundness

- **Read-only analysis** - Never modifies source evidence
- **Hash verification** - MD5/SHA256 image hashing
- **Audit logging** - All operations logged
- **Chain of custody** - Metadata preservation

## 📁 Project Structure

```
DForensics_Toolv3/
├── DForensics_Tool.py    # Main application (single file)
├── requirements.txt      # Python dependencies
├── README.md            # Documentation
├── logs/                # Analysis logs
├── reports/             # Generated reports
└── evidence/            # Evidence storage
```

## 🤝 Contributing

Contributions welcome! Please submit issues and pull requests.

## 📝 License

MIT License - See LICENSE file for details.

---

*Built for the Digital Forensics & Incident Response community*
