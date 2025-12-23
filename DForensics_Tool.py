#!/usr/bin/env python3
"""
DForensics Tool v3 - Disk Forensic Analysis System
A fully automated, production-grade forensic analysis tool for law enforcement

Features:
- E01/RAW disk image ingestion and verification
- Partition detection using The Sleuth Kit
- File system parsing (NTFS, FAT, EXT)
- Artifact extraction with complete metadata
- Deleted file detection and recovery
- CIA Triad-based evaluation
- MITRE ATT&CK framework integration
- Automated forensic report generation
- Professional GUI with dark/light themes

Author: DForensics Team
License: MIT
"""

import os
import sys
import re
import time
import csv
import json
import hashlib
import logging
import datetime
import threading
import tempfile
import argparse
import struct
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field, asdict
from zoneinfo import ZoneInfo

# PySide6 imports
from PySide6.QtCore import (Qt, QSize, QThread, Signal, Slot, QModelIndex,
                           QSortFilterProxyModel, QItemSelectionModel, QTimer,
                           QSettings, QPoint)
from PySide6.QtGui import (QIcon, QPixmap, QImage, QStandardItemModel, QStandardItem,
                          QFont, QColor, QPalette, QAction, QKeySequence, QCursor,
                          QActionGroup, QPainter, QBrush, QPen)
from PySide6.QtWidgets import (QApplication, QMainWindow, QSplitter, QTreeView, QListView,
                              QVBoxLayout, QHBoxLayout, QWidget, QLabel, QPushButton,
                              QToolBar, QStatusBar, QFileDialog, QDialog, QTabWidget,
                              QLineEdit, QComboBox, QCheckBox, QRadioButton, QButtonGroup,
                              QProgressBar, QMessageBox, QMenu, QToolButton, QFrame,
                              QScrollArea, QGridLayout, QSizePolicy, QStyle, QStyleFactory,
                              QTextEdit, QSpacerItem, QGroupBox, QFormLayout, QHeaderView,
                              QTableWidget, QTableWidgetItem, QProgressDialog, QTreeWidget,
                              QTreeWidgetItem, QTableView, QAbstractItemView, QInputDialog)

# Third-party forensic libraries
try:
    import pyewf
    PYEWF_AVAILABLE = True
except ImportError:
    PYEWF_AVAILABLE = False
    print("Warning: pyewf not available. E01 support will be limited.")

try:
    import pytsk3
    PYTSK3_AVAILABLE = True
except ImportError:
    PYTSK3_AVAILABLE = False
    print("Warning: pytsk3 not available. Install with: pip install pytsk3")

# Configure logging
logger = logging.getLogger('DForensics')


def setup_logging(log_file: str = None, file_level: int = logging.INFO, 
                  console_level: int = logging.INFO):
    """Set up logging configuration with persistent log files."""
    logger.setLevel(logging.DEBUG)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    
    # Console handler
    console = logging.StreamHandler()
    console.setLevel(console_level)
    console.setFormatter(formatter)
    logger.addHandler(console)
    
    # Create persistent log file with timestamp
    log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
    os.makedirs(log_dir, exist_ok=True)
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    persistent_log_file = os.path.join(log_dir, f"dforensics_{timestamp}.log")
    
    file_handler = logging.FileHandler(persistent_log_file, encoding='utf-8')
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    
    logger.info("=" * 60)
    logger.info(f"DForensics Tool v3 started at {datetime.datetime.now()}")
    logger.info(f"Log file: {persistent_log_file}")
    logger.info("=" * 60)


# ============================================================================
# EWF Image Handler (for E01 format support)
# ============================================================================

class EWFImgInfo(pytsk3.Img_Info if PYTSK3_AVAILABLE else object):
    """Wrapper for EWF (Expert Witness Format) image files."""
    
    def __init__(self, ewf_handle):
        self.ewf_handle = ewf_handle
        if PYTSK3_AVAILABLE:
            super(EWFImgInfo, self).__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)
    
    def close(self):
        self.ewf_handle.close()
    
    def read(self, offset: int, size: int) -> bytes:
        self.ewf_handle.seek(offset)
        return self.ewf_handle.read(size)
    
    def get_size(self) -> int:
        return self.ewf_handle.get_media_size()


# ============================================================================
# Data Classes for Forensic Artifacts
# ============================================================================

@dataclass
class PartitionInfo:
    """Partition information extracted from disk image"""
    index: int
    description: str
    offset: int
    size: int
    size_human: str
    file_system: Optional[str] = None
    

@dataclass
class FileEntry:
    """File entry with forensic metadata"""
    name: str
    path: str
    inode: int
    size: int
    size_human: str
    file_type: str  # file, directory, symlink
    allocated: bool
    deleted: bool
    
    # MAC timestamps
    created_time: Optional[datetime.datetime] = None
    modified_time: Optional[datetime.datetime] = None
    accessed_time: Optional[datetime.datetime] = None
    changed_time: Optional[datetime.datetime] = None
    
    # Metadata
    uid: int = 0
    gid: int = 0
    mode: str = ""
    
    # Extended info
    extension: str = ""
    category: str = ""
    mime_type: str = ""
    
    # Hashes
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    
    # Recovery info
    recoverable: bool = True
    partition_offset: int = 0
    
    # Hidden/System file attributes (for NTFS and Unix-like)
    is_hidden: bool = False
    is_system: bool = False
    is_readonly: bool = False
    is_archive: bool = False
    
    # Alternate Data Streams (NTFS)
    has_ads: bool = False
    ads_streams: List[Dict] = field(default_factory=list)  # List of {name, size}
    
    # Spoofing and Tampering Detection
    is_spoofed: bool = False
    spoofing_indicators: List[str] = field(default_factory=list)
    is_tampered: bool = False
    tampering_indicators: List[str] = field(default_factory=list)
    magic_bytes: str = ""  # First few bytes for file signature detection


@dataclass
class ADSEntry:
    """Alternate Data Stream entry for NTFS files"""
    parent_path: str
    stream_name: str
    size: int
    size_human: str
    inode: int
    parent_inode: int


@dataclass
class CIAAssessment:
    """CIA Triad Assessment Results"""
    confidentiality_score: float = 100.0
    integrity_score: float = 100.0
    availability_score: float = 100.0
    overall_score: float = 100.0
    risk_level: str = "low"
    
    confidentiality_findings: List[str] = field(default_factory=list)
    integrity_findings: List[str] = field(default_factory=list)
    availability_findings: List[str] = field(default_factory=list)
    
    recommendations: List[str] = field(default_factory=list)


@dataclass
class ForensicCase:
    """Forensic case information"""
    case_id: str
    case_name: str
    examiner: str
    created_at: str
    image_path: str
    image_type: str
    image_size: int
    image_hash_md5: str = ""
    image_hash_sha256: str = ""
    partitions: List[PartitionInfo] = field(default_factory=list)
    files: List[FileEntry] = field(default_factory=list)
    deleted_files: List[FileEntry] = field(default_factory=list)
    hidden_files: List[FileEntry] = field(default_factory=list)
    system_files: List[FileEntry] = field(default_factory=list)
    ads_entries: List[ADSEntry] = field(default_factory=list)
    cia_assessment: Optional[CIAAssessment] = None
    mitre_mappings: List[Dict] = field(default_factory=list)
    notes: str = ""


# ============================================================================
# Disk Image Analyzer - Core Forensic Engine
# ============================================================================

class DiskImageAnalyzer:
    """
    Core forensic analyzer using The Sleuth Kit
    Handles disk image ingestion, parsing, and artifact extraction
    """
    
    # File signature database (magic bytes) for spoofing detection
    FILE_SIGNATURES = {
        # Images
        b'\xFF\xD8\xFF': ['.jpg', '.jpeg'],  # JPEG
        b'\x89PNG\r\n\x1a\n': ['.png'],  # PNG
        b'GIF87a': ['.gif'],  # GIF87a
        b'GIF89a': ['.gif'],  # GIF89a
        b'BM': ['.bmp'],  # BMP
        b'II*\x00': ['.tif', '.tiff'],  # TIFF (little-endian)
        b'MM\x00*': ['.tif', '.tiff'],  # TIFF (big-endian)
        
        # Documents
        b'%PDF': ['.pdf'],  # PDF
        b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1': ['.doc', '.xls', '.ppt', '.msi'],  # MS Office (OLE)
        b'PK\x03\x04': ['.docx', '.xlsx', '.pptx', '.zip', '.jar', '.apk'],  # ZIP-based
        b'\x50\x4B\x05\x06': ['.docx', '.xlsx', '.pptx', '.zip'],  # Empty ZIP
        b'\x50\x4B\x07\x08': ['.docx', '.xlsx', '.pptx', '.zip'],  # ZIP spanned
        
        # Executables
        b'MZ': ['.exe', '.dll', '.sys'],  # Windows PE
        b'\x7FELF': ['.elf', '.so', ''],  # ELF (Linux)
        b'\xCA\xFE\xBA\xBE': ['.class'],  # Java class
        
        # Archives
        b'Rar!\x1a\x07': ['.rar'],  # RAR
        b'\x1f\x8b': ['.gz', '.tar.gz'],  # GZIP
        b'7z\xBC\xAF\x27\x1C': ['.7z'],  # 7-Zip
        
        # Media
        b'\x00\x00\x00\x18ftypmp42': ['.mp4'],  # MP4
        b'\x00\x00\x00\x14ftypisom': ['.mp4'],  # MP4
        b'\x00\x00\x00\x20ftypM4V': ['.m4v'],  # M4V
        b'ID3': ['.mp3'],  # MP3 with ID3
        b'\xFF\xFB': ['.mp3'],  # MP3
        b'RIFF': ['.wav', '.avi'],  # WAV/AVI (need to check further)
        
        # Database
        b'SQLite format 3': ['.sqlite', '.db', '.sqlite3'],  # SQLite
        
        # Others
        b'<!DOCTYPE html': ['.html', '.htm'],  # HTML
        b'<html': ['.html', '.htm'],  # HTML
        b'<?xml': ['.xml'],  # XML
        b'{': ['.json'],  # JSON (might start with {)
    }
    
    # File type categories
    FILE_CATEGORIES = {
        'documents': ['.doc', '.docx', '.pdf', '.txt', '.rtf', '.odt', '.xls', 
                     '.xlsx', '.ppt', '.pptx', '.csv'],
        'images': ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.raw', 
                  '.psd', '.svg', '.webp', '.ico'],
        'videos': ['.mp4', '.avi', '.mov', '.wmv', '.flv', '.mkv', '.webm', '.m4v'],
        'audio': ['.mp3', '.wav', '.flac', '.aac', '.ogg', '.wma', '.m4a'],
        'archives': ['.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'],
        'executables': ['.exe', '.dll', '.bat', '.ps1', '.sh', '.bin', '.msi'],
        'databases': ['.db', '.sqlite', '.mdb', '.accdb', '.sql'],
        'emails': ['.eml', '.msg', '.pst', '.ost'],
        'web': ['.html', '.htm', '.css', '.js', '.php', '.asp'],
        'system': ['.sys', '.ini', '.cfg', '.conf', '.log', '.dat', '.tmp']
    }
    
    # Sensitive file patterns for CIA assessment
    SENSITIVE_PATTERNS = [
        'password', 'passwd', 'shadow', 'credential', 'secret', 'key',
        'id_rsa', 'id_dsa', '.pem', '.key', '.env', 'token', 'api_key',
        'ssn', 'credit', 'bank', 'financial', 'medical', 'health'
    ]
    
    # Critical system files
    CRITICAL_SYSTEM_FILES = {
        'windows': [
            'Windows/System32/config/SAM',
            'Windows/System32/config/SYSTEM',
            'Windows/System32/config/SECURITY',
            'Windows/System32/config/SOFTWARE',
            'Users/*/NTUSER.DAT',
            '$MFT', '$LogFile'
        ],
        'linux': [
            'etc/passwd', 'etc/shadow', 'etc/group', 'etc/sudoers',
            'var/log/auth.log', 'var/log/syslog', 'home/*/.bash_history'
        ]
    }
    
    # MITRE ATT&CK mappings for forensic indicators (comprehensive)
    MITRE_INDICATORS = {
        'deleted_system_files': {
            'technique_id': 'T1070.004',
            'technique_name': 'Indicator Removal: File Deletion',
            'tactic': 'Defense Evasion',
            'description': 'Adversaries may delete files to remove evidence'
        },
        'hidden_files': {
            'technique_id': 'T1564.001', 
            'technique_name': 'Hide Artifacts: Hidden Files and Directories',
            'tactic': 'Defense Evasion',
            'description': 'Adversaries may hide artifacts to evade detection'
        },
        'credential_files': {
            'technique_id': 'T1552.001',
            'technique_name': 'Unsecured Credentials: Credentials In Files',
            'tactic': 'Credential Access',
            'description': 'Adversaries may search for credentials in files'
        },
        'executable_in_temp': {
            'technique_id': 'T1204.002',
            'technique_name': 'User Execution: Malicious File',
            'tactic': 'Execution',
            'description': 'Adversaries may execute malicious files from temp locations'
        },
        'registry_hives': {
            'technique_id': 'T1012',
            'technique_name': 'Query Registry',
            'tactic': 'Discovery',
            'description': 'Adversaries may query Windows Registry for information'
        },
        'file_spoofing': {
            'technique_id': 'T1036.008',
            'technique_name': 'Masquerading: Masquerade File Type',
            'tactic': 'Defense Evasion',
            'description': 'Adversaries may masquerade file types to evade defenses'
        },
        'timestamp_manipulation': {
            'technique_id': 'T1070.006',
            'technique_name': 'Indicator Removal: Timestomp',
            'tactic': 'Defense Evasion',
            'description': 'Adversaries may modify file timestamps to hide activity'
        },
        'alternate_data_streams': {
            'technique_id': 'T1564.004',
            'technique_name': 'Hide Artifacts: NTFS File Attributes',
            'tactic': 'Defense Evasion',
            'description': 'Adversaries may use NTFS alternate data streams to hide data'
        },
        'suspicious_extension': {
            'technique_id': 'T1036.007',
            'technique_name': 'Masquerading: Double File Extension',
            'tactic': 'Defense Evasion',
            'description': 'Adversaries may use double extensions to trick users'
        },
        # Additional MITRE techniques
        'browser_data': {
            'technique_id': 'T1539',
            'technique_name': 'Steal Web Session Cookie',
            'tactic': 'Credential Access',
            'description': 'Adversaries may steal web session cookies to access accounts'
        },
        'email_collection': {
            'technique_id': 'T1114.001',
            'technique_name': 'Email Collection: Local Email Collection',
            'tactic': 'Collection',
            'description': 'Adversaries may collect emails from local storage'
        },
        'archive_collection': {
            'technique_id': 'T1560.001',
            'technique_name': 'Archive Collected Data: Archive via Utility',
            'tactic': 'Collection',
            'description': 'Adversaries may compress collected data before exfiltration'
        },
        'encrypted_files': {
            'technique_id': 'T1486',
            'technique_name': 'Data Encrypted for Impact',
            'tactic': 'Impact',
            'description': 'Adversaries may encrypt data to disrupt availability'
        },
        'prefetch_files': {
            'technique_id': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution: Registry Run Keys',
            'tactic': 'Persistence',
            'description': 'Evidence of program execution persistence'
        },
        'scheduled_task': {
            'technique_id': 'T1053.005',
            'technique_name': 'Scheduled Task/Job: Scheduled Task',
            'tactic': 'Persistence',
            'description': 'Adversaries may use scheduled tasks for persistence'
        },
        'lnk_files': {
            'technique_id': 'T1547.009',
            'technique_name': 'Boot or Logon Autostart Execution: Shortcut Modification',
            'tactic': 'Persistence',
            'description': 'Adversaries may modify shortcuts for persistence'
        },
        'usb_artifacts': {
            'technique_id': 'T1052.001',
            'technique_name': 'Exfiltration Over Physical Medium: USB Device',
            'tactic': 'Exfiltration',
            'description': 'Evidence of USB device usage for data transfer'
        },
        'powershell_history': {
            'technique_id': 'T1059.001',
            'technique_name': 'Command and Scripting Interpreter: PowerShell',
            'tactic': 'Execution',
            'description': 'Evidence of PowerShell command execution'
        },
        'bash_history': {
            'technique_id': 'T1059.004',
            'technique_name': 'Command and Scripting Interpreter: Unix Shell',
            'tactic': 'Execution',
            'description': 'Evidence of shell command execution'
        },
        'network_config': {
            'technique_id': 'T1016',
            'technique_name': 'System Network Configuration Discovery',
            'tactic': 'Discovery',
            'description': 'Evidence of network configuration discovery'
        },
        'system_info': {
            'technique_id': 'T1082',
            'technique_name': 'System Information Discovery',
            'tactic': 'Discovery',
            'description': 'Evidence of system information gathering'
        },
        'account_discovery': {
            'technique_id': 'T1087.001',
            'technique_name': 'Account Discovery: Local Account',
            'tactic': 'Discovery',
            'description': 'Evidence of local account enumeration'
        },
        'data_staging': {
            'technique_id': 'T1074.001',
            'technique_name': 'Data Staged: Local Data Staging',
            'tactic': 'Collection',
            'description': 'Evidence of data being staged for exfiltration'
        },
        'clipboard_data': {
            'technique_id': 'T1115',
            'technique_name': 'Clipboard Data',
            'tactic': 'Collection',
            'description': 'Evidence of clipboard data collection'
        },
        'screen_capture': {
            'technique_id': 'T1113',
            'technique_name': 'Screen Capture',
            'tactic': 'Collection',
            'description': 'Evidence of screen capture activity'
        },
        'keylogger': {
            'technique_id': 'T1056.001',
            'technique_name': 'Input Capture: Keylogging',
            'tactic': 'Collection',
            'description': 'Evidence of keylogging activity'
        },
        'process_injection': {
            'technique_id': 'T1055',
            'technique_name': 'Process Injection',
            'tactic': 'Defense Evasion',
            'description': 'Evidence of process injection techniques'
        },
        'dll_side_loading': {
            'technique_id': 'T1574.002',
            'technique_name': 'Hijack Execution Flow: DLL Side-Loading',
            'tactic': 'Defense Evasion',
            'description': 'Evidence of DLL side-loading'
        },
        'rootkit': {
            'technique_id': 'T1014',
            'technique_name': 'Rootkit',
            'tactic': 'Defense Evasion',
            'description': 'Evidence of rootkit installation'
        }
    }
    
    def __init__(self, image_path: str):
        """Initialize the disk image analyzer"""
        self.image_path = Path(image_path)
        self.img_info = None
        self.fs_info = None
        self.partitions: List[PartitionInfo] = []
        self.files: List[FileEntry] = []
        self.deleted_files: List[FileEntry] = []
        self.hidden_files: List[FileEntry] = []
        self.system_files: List[FileEntry] = []
        self.ads_entries: List[ADSEntry] = []
        self.cia_assessment: Optional[CIAAssessment] = None
        self.mitre_mappings: List[Dict] = []
        
        # Statistics
        self.stats = {
            'partitions_found': 0,
            'files_found': 0,
            'deleted_files_found': 0,
            'hidden_files_found': 0,
            'system_files_found': 0,
            'ads_entries_found': 0,
            'directories_found': 0,
            'total_size': 0,
            'start_time': None,
            'end_time': None
        }
        
        logger.info(f"Initialized analyzer for: {image_path}")
    
    def open_image(self) -> bool:
        """Open the disk image file"""
        if not self.image_path.exists():
            raise FileNotFoundError(f"Image file not found: {self.image_path}")
        
        logger.info(f"Opening image: {self.image_path}")
        
        try:
            if self.image_path.suffix.lower() in ['.e01', '.s01', '.ex01']:
                if not PYEWF_AVAILABLE:
                    raise RuntimeError("pyewf not available for E01 support")
                
                # Open E01 with pyewf
                normalized_path = os.path.normpath(str(self.image_path))
                filenames = pyewf.glob(normalized_path)
                
                if not filenames:
                    raise RuntimeError(f"No E01 segments found: {normalized_path}")
                
                ewf_handle = pyewf.handle()
                ewf_handle.open(filenames)
                self.img_info = EWFImgInfo(ewf_handle)
                
                logger.info(f"Opened E01 image: {self.image_path}")
                
            else:
                # Open RAW/DD image
                if not PYTSK3_AVAILABLE:
                    raise RuntimeError("pytsk3 not available")
                
                self.img_info = pytsk3.Img_Info(str(self.image_path))
                logger.info(f"Opened RAW image: {self.image_path}")
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to open image: {e}")
            raise RuntimeError(f"Error opening image: {str(e)}")
    
    # Meta partition patterns to skip (these are not actual data partitions)
    META_PARTITION_PATTERNS = [
        'unallocated', 'extended', 'primary table', 'gpt header', 
        'safety table', 'partition table', 'meta', 'reserved'
    ]
    
    def _is_meta_partition(self, description: str) -> bool:
        """Check if a partition description indicates a meta/table entry (not a data partition)"""
        desc_lower = description.lower()
        for pattern in self.META_PARTITION_PATTERNS:
            if pattern in desc_lower:
                return True
        return False
    
    def detect_partitions(self) -> List[PartitionInfo]:
        """Detect partitions in the disk image"""
        logger.info("Detecting partitions...")
        self.partitions = []
        
        try:
            volume = pytsk3.Volume_Info(self.img_info)
            
            for idx, part in enumerate(volume):
                try:
                    desc = part.desc.decode('utf-8', errors='replace')
                    
                    # Skip meta entries (partition tables, unallocated, etc.)
                    if self._is_meta_partition(desc):
                        logger.debug(f"Skipping meta partition: {desc}")
                        continue
                    
                    size_bytes = part.len * volume.info.block_size
                    
                    # Skip very small partitions (likely metadata)
                    if size_bytes < 1024 * 1024:  # Less than 1MB
                        logger.debug(f"Skipping small partition: {desc} ({size_bytes} bytes)")
                        continue
                    
                    partition = PartitionInfo(
                        index=idx,
                        description=desc,
                        offset=part.start * volume.info.block_size,
                        size=size_bytes,
                        size_human=self._human_readable_size(size_bytes)
                    )
                    
                    # Try to detect file system type
                    partition.file_system = self._detect_fs_type(partition.offset)
                    
                    self.partitions.append(partition)
                    logger.info(f"Found partition: {desc} ({partition.size_human})")
                    
                except Exception as e:
                    logger.debug(f"Error processing partition: {e}")
            
            self.stats['partitions_found'] = len(self.partitions)
            
        except Exception as e:
            logger.warning(f"Volume detection failed, trying as logical volume: {e}")
            
            # Try opening as logical volume (no partition table)
            try:
                self.fs_info = pytsk3.FS_Info(self.img_info)
                size_bytes = self.img_info.get_size()
                
                partition = PartitionInfo(
                    index=0,
                    description='Logical Volume',
                    offset=0,
                    size=size_bytes,
                    size_human=self._human_readable_size(size_bytes)
                )
                
                self.partitions.append(partition)
                self.stats['partitions_found'] = 1
                logger.info(f"Detected logical volume: {partition.size_human}")
                
            except Exception as inner_e:
                logger.error(f"Failed to open as logical volume: {inner_e}")
        
        return self.partitions
    
    def _detect_fs_type(self, offset: int) -> Optional[str]:
        """Detect file system type at given offset"""
        try:
            fs = pytsk3.FS_Info(self.img_info, offset=offset)
            fs_type = fs.info.ftype
            
            fs_types = {
                pytsk3.TSK_FS_TYPE_NTFS: 'NTFS',
                pytsk3.TSK_FS_TYPE_FAT12: 'FAT12',
                pytsk3.TSK_FS_TYPE_FAT16: 'FAT16',
                pytsk3.TSK_FS_TYPE_FAT32: 'FAT32',
                pytsk3.TSK_FS_TYPE_EXFAT: 'exFAT',
                pytsk3.TSK_FS_TYPE_EXT2: 'EXT2',
                pytsk3.TSK_FS_TYPE_EXT3: 'EXT3',
                pytsk3.TSK_FS_TYPE_EXT4: 'EXT4',
                pytsk3.TSK_FS_TYPE_HFS: 'HFS+',
                pytsk3.TSK_FS_TYPE_ISO9660: 'ISO9660',
            }
            
            return fs_types.get(fs_type, 'Unknown')
            
        except Exception:
            return None
    
    def select_partition(self, partition_index: int) -> bool:
        """Select a partition for analysis"""
        if not self.partitions:
            raise RuntimeError("No partitions detected")
        
        if partition_index < 0 or partition_index >= len(self.partitions):
            raise ValueError(f"Invalid partition index: {partition_index}")
        
        partition = self.partitions[partition_index]
        logger.info(f"Selected partition: {partition.description}")
        
        try:
            self.fs_info = pytsk3.FS_Info(self.img_info, offset=partition.offset)
            logger.info("File system opened successfully")
            return True
            
        except Exception as e:
            logger.error(f"Error opening file system: {e}")
            raise RuntimeError(f"Error opening filesystem: {str(e)}")
    
    def scan_files(self, path: str = "/", recursive: bool = True,
                   include_deleted: bool = True, 
                   progress_callback: callable = None) -> List[FileEntry]:
        """Scan files in the file system"""
        logger.info(f"Scanning files from: {path}")
        self.files = []
        self.deleted_files = []
        self.hidden_files = []
        self.system_files = []
        self.ads_entries = []
        self.stats['start_time'] = time.time()
        
        self._scan_directory(path, recursive, include_deleted, progress_callback)
        
        self.stats['end_time'] = time.time()
        self.stats['files_found'] = len([f for f in self.files if f.file_type != 'directory'])
        self.stats['directories_found'] = len([f for f in self.files if f.file_type == 'directory'])
        self.stats['deleted_files_found'] = len(self.deleted_files)
        self.stats['hidden_files_found'] = len(self.hidden_files)
        self.stats['system_files_found'] = len(self.system_files)
        self.stats['ads_entries_found'] = len(self.ads_entries)
        
        duration = self.stats['end_time'] - self.stats['start_time']
        logger.info(f"Scan complete: {self.stats['files_found']} files, "
                   f"{self.stats['deleted_files_found']} deleted, "
                   f"{self.stats['hidden_files_found']} hidden, "
                   f"{self.stats['ads_entries_found']} ADS in {duration:.2f}s")
        
        return self.files
    
    def _scan_directory(self, path: str, recursive: bool, 
                        include_deleted: bool, progress_callback: callable,
                        current_path: str = ""):
        """Recursively scan a directory"""
        try:
            directory = self.fs_info.open_dir(path=path)
            
            for entry in directory:
                try:
                    if not hasattr(entry, 'info') or not hasattr(entry.info, 'name'):
                        continue
                    
                    name = entry.info.name.name
                    if isinstance(name, bytes):
                        name = name.decode('utf-8', errors='replace')
                    
                    # Skip . and ..
                    if name in ['.', '..']:
                        continue
                    
                    meta = entry.info.meta
                    if meta is None:
                        continue
                    
                    # Check if deleted
                    is_deleted = False
                    is_allocated = True
                    
                    if hasattr(entry.info.name, 'flags'):
                        flags = entry.info.name.flags
                        if hasattr(pytsk3, 'TSK_FS_NAME_FLAG_UNALLOC'):
                            is_deleted = bool(flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
                            is_allocated = not is_deleted
                    
                    if is_deleted and not include_deleted:
                        continue
                    
                    # Build path
                    file_path = f"{current_path}/{name}" if current_path else f"/{name}"
                    
                    # Determine file type
                    is_directory = (meta.type == pytsk3.TSK_FS_META_TYPE_DIR)
                    file_type = 'directory' if is_directory else 'file'
                    
                    # Detect hidden and system files
                    is_hidden = self._is_hidden_file(name, meta)
                    is_system = self._is_system_file(name, file_path, meta)
                    is_readonly = False
                    is_archive = False
                    
                    # Check NTFS file attributes if available
                    if hasattr(meta, 'flags'):
                        # NTFS attributes from TSK meta flags
                        meta_flags = meta.flags if meta.flags else 0
                        # Note: TSK meta flags are different from file attributes
                        # We detect based on name patterns for hidden/system
                    
                    # Create file entry
                    file_entry = FileEntry(
                        name=name,
                        path=file_path,
                        inode=meta.addr,
                        size=meta.size,
                        size_human=self._human_readable_size(meta.size),
                        file_type=file_type,
                        allocated=is_allocated,
                        deleted=is_deleted,
                        uid=meta.uid,
                        gid=meta.gid,
                        mode=oct(meta.mode) if meta.mode else "",
                        extension=Path(name).suffix.lower(),
                        partition_offset=self.fs_info.info.offset if hasattr(self.fs_info.info, 'offset') else 0,
                        is_hidden=is_hidden,
                        is_system=is_system,
                        is_readonly=is_readonly,
                        is_archive=is_archive
                    )
                    
                    # Extract timestamps
                    if meta.crtime:
                        file_entry.created_time = datetime.datetime.fromtimestamp(
                            meta.crtime, tz=datetime.timezone.utc)
                    if meta.mtime:
                        file_entry.modified_time = datetime.datetime.fromtimestamp(
                            meta.mtime, tz=datetime.timezone.utc)
                    if meta.atime:
                        file_entry.accessed_time = datetime.datetime.fromtimestamp(
                            meta.atime, tz=datetime.timezone.utc)
                    if meta.ctime:
                        file_entry.changed_time = datetime.datetime.fromtimestamp(
                            meta.ctime, tz=datetime.timezone.utc)
                    
                    # Categorize file
                    file_entry.category = self._categorize_file(file_entry.extension)
                    
                    # Check for Alternate Data Streams (NTFS)
                    if not is_directory:
                        ads_list = self._get_alternate_data_streams(entry, file_path, meta.addr)
                        if ads_list:
                            file_entry.has_ads = True
                            file_entry.ads_streams = ads_list
                        
                        # Detect spoofing and tampering for regular files
                        # For spoofing: Read first bytes for magic byte analysis (up to 1KB or file size, whichever is smaller)
                        file_content = None
                        if meta.size > 0:
                            try:
                                file_obj = self.fs_info.open_meta(inode=meta.addr)
                                # Read up to first 1KB - sufficient for magic byte detection
                                file_content = file_obj.read_random(0, min(meta.size, 1024))
                            except Exception as e:
                                logger.debug(f"Could not read file content for spoofing detection: {e}")
                        
                        # Detect spoofing (based on magic bytes - needs file content)
                        is_spoofed, spoofing_indicators = self._detect_file_spoofing(file_entry, file_content)
                        file_entry.is_spoofed = is_spoofed
                        file_entry.spoofing_indicators = spoofing_indicators
                        
                        # Detect tampering (based on timestamps - always runs, no file content needed)
                        is_tampered, tampering_indicators = self._detect_file_tampering(file_entry)
                        file_entry.is_tampered = is_tampered
                        file_entry.tampering_indicators = tampering_indicators
                    
                    # Add to appropriate lists
                    if is_deleted:
                        self.deleted_files.append(file_entry)
                    if is_hidden:
                        self.hidden_files.append(file_entry)
                    if is_system:
                        self.system_files.append(file_entry)
                    self.files.append(file_entry)
                    
                    # Recurse into directories
                    if recursive and is_directory:
                        try:
                            self._scan_directory(
                                file_path, recursive, include_deleted,
                                progress_callback, file_path
                            )
                        except Exception as e:
                            logger.debug(f"Cannot traverse {file_path}: {e}")
                    
                    # Progress callback
                    if progress_callback and len(self.files) % 100 == 0:
                        progress_callback(len(self.files))
                        
                except Exception as e:
                    logger.debug(f"Error processing entry: {e}")
                    
        except Exception as e:
            logger.error(f"Error scanning directory {path}: {e}")
    
    def _is_hidden_file(self, name: str, meta) -> bool:
        """Check if a file is hidden (Unix hidden or NTFS hidden attribute)"""
        # Unix-style hidden files start with .
        if name.startswith('.') and name not in ['.', '..']:
            return True
        
        # Check NTFS hidden attribute via name patterns or meta info
        # Common hidden Windows files
        hidden_patterns = ['desktop.ini', 'thumbs.db', 'ntuser.dat', 
                          '$recycle.bin', 'system volume information']
        if name.lower() in hidden_patterns:
            return True
        
        return False
    
    def _is_system_file(self, name: str, path: str, meta) -> bool:
        """Check if a file is a system file"""
        name_lower = name.lower()
        path_lower = path.lower()
        
        # NTFS system files (start with $)
        if name.startswith('$'):
            return True
        
        # Windows system files and directories
        system_patterns = [
            'windows/system32', 'windows/syswow64', 'windows/winsxs',
            'pagefile.sys', 'hiberfil.sys', 'swapfile.sys',
            'bootmgr', 'ntldr', 'ntdetect.com', 'boot.ini',
            'system volume information', 'config/sam', 'config/system',
            'config/security', 'config/software', 'config/default'
        ]
        
        for pattern in system_patterns:
            if pattern in path_lower or pattern in name_lower:
                return True
        
        # Linux system files
        linux_system = ['/etc/', '/boot/', '/proc/', '/sys/', '/dev/']
        for sys_path in linux_system:
            if path_lower.startswith(sys_path):
                return True
        
        return False
    
    def _get_alternate_data_streams(self, entry, file_path: str, parent_inode: int) -> List[Dict]:
        """Get Alternate Data Streams for NTFS files"""
        ads_list = []
        
        try:
            # Check if file system is NTFS
            fs_type = self.fs_info.info.ftype
            if fs_type != pytsk3.TSK_FS_TYPE_NTFS:
                return ads_list
            
            # Open file by inode to get all attributes
            file_obj = self.fs_info.open_meta(inode=parent_inode)
            
            # Iterate through attributes looking for $DATA streams
            for attr in file_obj:
                # Check if this is a named $DATA attribute (ADS)
                if attr.info.type == pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA:
                    attr_name = ""
                    if attr.info.name:
                        attr_name = attr.info.name
                        if isinstance(attr_name, bytes):
                            attr_name = attr_name.decode('utf-8', errors='replace')
                    
                    # Skip the default (unnamed) $DATA stream
                    if attr_name and attr_name != "":
                        ads_entry = ADSEntry(
                            parent_path=file_path,
                            stream_name=attr_name,
                            size=attr.info.size,
                            size_human=self._human_readable_size(attr.info.size),
                            inode=attr.info.id,
                            parent_inode=parent_inode
                        )
                        self.ads_entries.append(ads_entry)
                        ads_list.append({
                            'name': attr_name,
                            'size': attr.info.size,
                            'size_human': self._human_readable_size(attr.info.size)
                        })
                        
        except Exception as e:
            logger.debug(f"Error getting ADS for {file_path}: {e}")
        
        return ads_list
    
    def _categorize_file(self, extension: str) -> str:
        """Categorize file by extension"""
        ext = extension.lower()
        for category, extensions in self.FILE_CATEGORIES.items():
            if ext in extensions:
                return category
        return 'other'
    
    def _detect_file_spoofing(self, file_entry: FileEntry, file_content: bytes = None) -> Tuple[bool, List[str]]:
        """
        Detect file spoofing by comparing extension with magic bytes.
        Returns (is_spoofed, list_of_indicators)
        """
        indicators = []
        
        # If no content provided or file is too small, skip magic bytes check
        if not file_content or len(file_content) < 4:
            return False, indicators
        
        # Extract magic bytes (first 16 bytes for comparison)
        magic_bytes = file_content[:16]
        file_entry.magic_bytes = ' '.join(f'{b:02X}' for b in magic_bytes[:8])
        
        # Check if magic bytes match any known signature
        detected_extensions = []
        for signature, extensions in self.FILE_SIGNATURES.items():
            if magic_bytes.startswith(signature):
                detected_extensions = extensions
                break
        
        # If we detected a signature and it doesn't match the file extension
        if detected_extensions and file_entry.extension:
            ext_lower = file_entry.extension.lower()
            if ext_lower not in detected_extensions:
                # Extension mismatch - possible spoofing
                indicators.append(f"Extension mismatch: file has {ext_lower} but content suggests {detected_extensions[0]}")
                return True, indicators
        
        # Check for suspicious double extensions
        if file_entry.name.count('.') > 1:
            parts = file_entry.name.split('.')
            if len(parts) >= 3:
                # Check if second-to-last extension is suspicious
                second_ext = '.' + parts[-2].lower()
                if second_ext in ['.jpg', '.png', '.pdf', '.doc', '.txt']:
                    indicators.append(f"Suspicious double extension: {second_ext}{file_entry.extension}")
                    return True, indicators
        
        return len(indicators) > 0, indicators
    
    def _detect_file_tampering(self, file_entry: FileEntry) -> Tuple[bool, List[str]]:
        """
        Detect file tampering based on timestamp anomalies and other indicators.
        Returns (is_tampered, list_of_indicators)
        """
        indicators = []
        
        # Check 1: Modified time before created time (timestamp manipulation)
        if file_entry.modified_time and file_entry.created_time:
            if file_entry.modified_time < file_entry.created_time:
                indicators.append(f"Modified time ({file_entry.modified_time}) is before created time ({file_entry.created_time})")
        
        # Check 2: Accessed time before created time
        if file_entry.accessed_time and file_entry.created_time:
            if file_entry.accessed_time < file_entry.created_time:
                indicators.append(f"Accessed time ({file_entry.accessed_time}) is before created time ({file_entry.created_time})")
        
        # Check 3: Changed (metadata change) time before created time
        if file_entry.changed_time and file_entry.created_time:
            if file_entry.changed_time < file_entry.created_time:
                indicators.append(f"Changed time ({file_entry.changed_time}) is before created time ({file_entry.created_time})")
        
        # Check 4: All timestamps are exactly the same (suspicious)
        if (file_entry.created_time and file_entry.modified_time and 
            file_entry.accessed_time and file_entry.changed_time):
            if (file_entry.created_time == file_entry.modified_time == 
                file_entry.accessed_time == file_entry.changed_time):
                indicators.append("All timestamps are identical (possible timestomping)")
        
        # Check 5: Timestamps in the future
        now = datetime.datetime.now(datetime.timezone.utc)
        for ts_name, ts_value in [
            ('Created', file_entry.created_time),
            ('Modified', file_entry.modified_time),
            ('Accessed', file_entry.accessed_time),
            ('Changed', file_entry.changed_time)
        ]:
            if ts_value and ts_value > now:
                indicators.append(f"{ts_name} timestamp is in the future: {ts_value}")
        
        # Check 6: Timestamps too old (before 1980 - suspicious for most modern systems)
        min_date = datetime.datetime(1980, 1, 1, tzinfo=datetime.timezone.utc)
        for ts_name, ts_value in [
            ('Created', file_entry.created_time),
            ('Modified', file_entry.modified_time)
        ]:
            if ts_value and ts_value < min_date:
                indicators.append(f"{ts_name} timestamp is suspiciously old: {ts_value}")
        
        # Check 7: Executable in suspicious locations (possible malware)
        if file_entry.extension.lower() in ['.exe', '.dll', '.bat', '.ps1', '.sh', '.scr', '.vbs']:
            path_lower = file_entry.path.lower()
            suspicious_paths = ['temp', 'tmp', 'appdata\\local\\temp', 'downloads', '$recycle.bin']
            for susp_path in suspicious_paths:
                if susp_path in path_lower:
                    indicators.append(f"Executable in suspicious location: {susp_path}")
                    break
        
        return len(indicators) > 0, indicators
    
    def calculate_image_hash(self, algorithms: List[str] = None,
                            progress_callback: callable = None) -> Dict[str, str]:
        """Calculate hash of the disk image"""
        if algorithms is None:
            algorithms = ['MD5', 'SHA256']
        
        logger.info(f"Calculating image hashes: {algorithms}")
        
        hashers = {}
        for algo in algorithms:
            if algo.upper() == 'MD5':
                hashers['MD5'] = hashlib.md5()
            elif algo.upper() == 'SHA1':
                hashers['SHA1'] = hashlib.sha1()
            elif algo.upper() == 'SHA256':
                hashers['SHA256'] = hashlib.sha256()
        
        chunk_size = 64 * 1024 * 1024  # 64MB
        total_size = self.image_path.stat().st_size
        bytes_read = 0
        
        try:
            with open(self.image_path, 'rb') as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    for hasher in hashers.values():
                        hasher.update(chunk)
                    
                    bytes_read += len(chunk)
                    
                    if progress_callback:
                        progress = int((bytes_read / total_size) * 100)
                        progress_callback(progress)
            
            result = {algo: hasher.hexdigest() for algo, hasher in hashers.items()}
            logger.info(f"Hash calculation complete: {result}")
            return result
            
        except Exception as e:
            logger.error(f"Hash calculation failed: {e}")
            return {}
    
    def extract_file(self, file_entry: FileEntry, output_path: str) -> bool:
        """Extract a file from the disk image"""
        try:
            # Create output directory if needed
            output_dir = os.path.dirname(output_path)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir, exist_ok=True)
            
            file_obj = self.fs_info.open_meta(inode=file_entry.inode)
            
            with open(output_path, 'wb') as out:
                offset = 0
                size = file_entry.size
                
                if size == 0:
                    logger.info(f"Extracted empty file: {file_entry.path} -> {output_path}")
                    return True
                
                while offset < size:
                    chunk_size = min(1024 * 1024, size - offset)
                    data = file_obj.read_random(offset, chunk_size)
                    
                    if not data:
                        break
                    
                    out.write(data)
                    offset += len(data)
            
            logger.info(f"Extracted: {file_entry.path} -> {output_path}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to extract {file_entry.path}: {e}")
            return False
    
    def recover_deleted_file(self, file_entry: FileEntry, output_path: str) -> Tuple[bool, str]:
        """
        Recover a deleted file from the disk image.
        Returns (success, message) tuple.
        """
        if not file_entry.deleted:
            return False, "File is not marked as deleted"
        
        if file_entry.file_type == 'directory':
            return False, "Cannot recover directories directly"
        
        try:
            # Try to open the file by inode
            file_obj = self.fs_info.open_meta(inode=file_entry.inode)
            
            # Create output directory if needed
            output_dir = os.path.dirname(output_path)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir, exist_ok=True)
            
            bytes_recovered = 0
            with open(output_path, 'wb') as out:
                offset = 0
                size = file_entry.size
                
                if size == 0:
                    logger.info(f"Recovered empty deleted file: {file_entry.path} -> {output_path}")
                    return True, f"Recovered empty file: {file_entry.name}"
                
                # Read in chunks
                while offset < size:
                    chunk_size = min(1024 * 1024, size - offset)  # 1MB chunks
                    try:
                        data = file_obj.read_random(offset, chunk_size)
                        if not data:
                            logger.debug(f"No more data at offset {offset}")
                            break
                        out.write(data)
                        bytes_recovered += len(data)
                        offset += len(data)
                    except Exception as read_error:
                        logger.warning(f"Read error at offset {offset}: {read_error}")
                        # For deleted files, some data blocks may be overwritten
                        # Try to skip this chunk and continue
                        offset += chunk_size
                        # Optionally write zeros for missing data
                        if offset < size:
                            missing_size = min(chunk_size, size - offset)
                            out.write(b'\x00' * missing_size)
            
            if bytes_recovered > 0:
                recovery_percentage = (bytes_recovered / size * 100) if size > 0 else 100
                logger.info(f"Recovered deleted file: {file_entry.path} -> {output_path} ({bytes_recovered}/{size} bytes, {recovery_percentage:.1f}%)")
                return True, f"Recovered {self._human_readable_size(bytes_recovered)} of {self._human_readable_size(size)} ({recovery_percentage:.1f}%)"
            else:
                # Remove empty/failed file
                if os.path.exists(output_path):
                    os.remove(output_path)
                return False, "No data could be recovered (file may be overwritten)"
            
        except Exception as e:
            logger.error(f"Failed to recover deleted file {file_entry.path}: {e}")
            return False, f"Recovery failed: {str(e)}"
    
    def extract_ads(self, ads_entry: ADSEntry, output_path: str) -> Tuple[bool, str]:
        """
        Extract an Alternate Data Stream from an NTFS file.
        Returns (success, message) tuple.
        """
        try:
            # Open the parent file by inode
            file_obj = self.fs_info.open_meta(inode=ads_entry.parent_inode)
            
            # Find the specific ADS attribute and read directly from it
            for attr in file_obj:
                if attr.info.type == pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA:
                    attr_name = ""
                    if attr.info.name:
                        attr_name = attr.info.name
                        if isinstance(attr_name, bytes):
                            attr_name = attr_name.decode('utf-8', errors='replace')
                    
                    if attr_name == ads_entry.stream_name:
                        # Found the ADS, extract it by reading the attribute directly
                        os.makedirs(os.path.dirname(output_path), exist_ok=True)
                        
                        # The attribute object itself can be iterated/read
                        # We need to use the open method with specific attribute
                        try:
                            # Try to open with specific attribute type and id
                            file_with_attr = self.fs_info.open_meta(
                                inode=ads_entry.parent_inode,
                                attr_type=attr.info.type,
                                attr_id=attr.info.id
                            )
                            
                            size = attr.info.size
                            with open(output_path, 'wb') as out:
                                offset = 0
                                while offset < size:
                                    chunk_size = min(1024 * 1024, size - offset)
                                    data = file_with_attr.read_random(offset, chunk_size)
                                    if not data:
                                        break
                                    out.write(data)
                                    offset += len(data)
                            
                            logger.info(f"Extracted ADS: {ads_entry.parent_path}:{ads_entry.stream_name} -> {output_path}")
                            return True, f"Extracted {self._human_readable_size(size)}"
                        except TypeError:
                            # Fallback: some pytsk3 versions don't support attr_type/attr_id
                            # In this case, we can only report that extraction is not supported
                            logger.warning(f"ADS extraction not supported by this pytsk3 version")
                            return False, "ADS extraction requires newer pytsk3 version"
            
            return False, "ADS stream not found"
            
        except Exception as e:
            logger.error(f"Failed to extract ADS {ads_entry.stream_name}: {e}")
            return False, f"Extraction failed: {str(e)}"
    
    def get_file_content(self, file_entry: FileEntry, max_bytes: int = 65536) -> bytes:
        """Get file content for preview (limited to max_bytes)"""
        try:
            file_obj = self.fs_info.open_meta(inode=file_entry.inode)
            size = min(file_entry.size, max_bytes)
            
            if size == 0:
                return b''
            
            return file_obj.read_random(0, size)
            
        except Exception as e:
            logger.error(f"Failed to read file content {file_entry.path}: {e}")
            return b''
    
    def calculate_file_hash(self, file_entry: FileEntry, algorithms: List[str] = None) -> Dict[str, str]:
        """Calculate hash of a specific file"""
        if algorithms is None:
            algorithms = ['MD5', 'SHA256']
        
        hashers = {}
        for algo in algorithms:
            if algo.upper() == 'MD5':
                hashers['MD5'] = hashlib.md5()
            elif algo.upper() == 'SHA1':
                hashers['SHA1'] = hashlib.sha1()
            elif algo.upper() == 'SHA256':
                hashers['SHA256'] = hashlib.sha256()
        
        try:
            file_obj = self.fs_info.open_meta(inode=file_entry.inode)
            offset = 0
            size = file_entry.size
            
            while offset < size:
                chunk_size = min(1024 * 1024, size - offset)
                data = file_obj.read_random(offset, chunk_size)
                if not data:
                    break
                for hasher in hashers.values():
                    hasher.update(data)
                offset += len(data)
            
            return {algo: hasher.hexdigest() for algo, hasher in hashers.items()}
            
        except Exception as e:
            logger.error(f"Failed to hash file {file_entry.path}: {e}")
            return {}
    
    def perform_cia_assessment(self) -> CIAAssessment:
        """Perform CIA Triad assessment on extracted artifacts"""
        logger.info("Performing CIA Triad assessment...")
        
        assessment = CIAAssessment()
        c_penalties = []
        i_penalties = []
        a_penalties = []
        
        # Detect OS type
        os_type = self._detect_os_type()
        
        for entry in self.files:
            name_lower = entry.name.lower()
            path_lower = entry.path.lower()
            
            # CONFIDENTIALITY CHECKS
            # Check for sensitive files
            for pattern in self.SENSITIVE_PATTERNS:
                if pattern in name_lower or pattern in path_lower:
                    assessment.confidentiality_findings.append(
                        f"Potential sensitive file: {entry.path}"
                    )
                    c_penalties.append(5)
                    
                    # MITRE mapping for credential files
                    if pattern in ['password', 'passwd', 'credential', 'key']:
                        self._add_mitre_mapping('credential_files', entry.path)
                    break
            
            # Check permissions (world-readable sensitive files)
            if entry.mode and '7' in entry.mode[-1:]:
                assessment.confidentiality_findings.append(
                    f"World-writable file: {entry.path}"
                )
                c_penalties.append(3)
            
            # INTEGRITY CHECKS
            # Check for timestamp anomalies
            if entry.modified_time and entry.created_time:
                if entry.modified_time < entry.created_time:
                    assessment.integrity_findings.append(
                        f"Timestamp anomaly (modified < created): {entry.path}"
                    )
                    i_penalties.append(5)
            
            # Check for hidden files in suspicious locations
            if name_lower.startswith('.') and 'tmp' in path_lower:
                assessment.integrity_findings.append(
                    f"Hidden file in temp: {entry.path}"
                )
                i_penalties.append(3)
                self._add_mitre_mapping('hidden_files', entry.path)
            
            # Check executables in temp folders
            if entry.extension in ['.exe', '.dll', '.bat', '.ps1', '.sh']:
                if 'temp' in path_lower or 'tmp' in path_lower:
                    assessment.integrity_findings.append(
                        f"Executable in temp folder: {entry.path}"
                    )
                    i_penalties.append(7)
                    self._add_mitre_mapping('executable_in_temp', entry.path)
            
            # Check for spoofed files
            if entry.is_spoofed:
                assessment.integrity_findings.append(
                    f"Spoofed file detected: {entry.path} - {', '.join(entry.spoofing_indicators[:2])}"
                )
                i_penalties.append(8)
                # Add MITRE mapping for file spoofing
                self._add_mitre_mapping('file_spoofing', entry.path)
                
                # Check for double extensions
                if 'double extension' in ' '.join(entry.spoofing_indicators).lower():
                    self._add_mitre_mapping('suspicious_extension', entry.path)
            
            # Check for tampered files
            if entry.is_tampered:
                assessment.integrity_findings.append(
                    f"Tampered file detected: {entry.path} - {', '.join(entry.tampering_indicators[:2])}"
                )
                i_penalties.append(6)
                # Add MITRE mapping for timestamp manipulation
                self._add_mitre_mapping('timestamp_manipulation', entry.path)
            
            # Check for ADS (Alternate Data Streams)
            if entry.has_ads:
                assessment.integrity_findings.append(
                    f"File with Alternate Data Streams: {entry.path} ({len(entry.ads_streams)} streams)"
                )
                i_penalties.append(4)
                self._add_mitre_mapping('alternate_data_streams', entry.path)
            
            # Additional MITRE mappings based on file type
            # Browser artifacts
            if any(browser in path_lower for browser in ['chrome', 'firefox', 'edge', 'safari', 'opera']):
                if any(artifact in entry.name.lower() for artifact in ['cookies', 'history', 'login', 'session']):
                    self._add_mitre_mapping('browser_data', entry.path)
            
            # Email artifacts
            if entry.category == 'emails' or entry.extension in ['.pst', '.ost', '.eml', '.msg']:
                self._add_mitre_mapping('email_collection', entry.path)
            
            # PowerShell history
            if 'powershell' in path_lower and 'history' in path_lower:
                self._add_mitre_mapping('powershell_history', entry.path)
            
            # Bash history
            if '.bash_history' in entry.name.lower() or '.zsh_history' in entry.name.lower():
                self._add_mitre_mapping('bash_history', entry.path)
            
            # LNK files (shortcuts)
            if entry.extension == '.lnk':
                self._add_mitre_mapping('lnk_files', entry.path)
            
            # Prefetch files
            if entry.extension == '.pf' or 'prefetch' in path_lower:
                self._add_mitre_mapping('prefetch_files', entry.path)
            
            # Scheduled tasks
            if 'tasks' in path_lower and (entry.extension == '.job' or entry.extension == '.xml'):
                self._add_mitre_mapping('scheduled_task', entry.path)
            
            # USB artifacts
            if 'usb' in path_lower or 'setupapi' in entry.name.lower():
                self._add_mitre_mapping('usb_artifacts', entry.path)
        
        # Count spoofed and tampered files for reporting
        spoofed_count = len([f for f in self.files if f.is_spoofed])
        tampered_count = len([f for f in self.files if f.is_tampered])
        
        if spoofed_count > 0:
            assessment.integrity_findings.append(
                f"Total spoofed files detected: {spoofed_count}"
            )
        
        if tampered_count > 0:
            assessment.integrity_findings.append(
                f"Total tampered files detected: {tampered_count}"
            )
        
        # AVAILABILITY CHECKS
        # Check for deleted files
        if self.deleted_files:
            assessment.availability_findings.append(
                f"Found {len(self.deleted_files)} deleted files"
            )
            
            # Check if critical system files are deleted
            deleted_critical = 0
            for deleted in self.deleted_files:
                path_lower = deleted.path.lower()
                critical_files = self.CRITICAL_SYSTEM_FILES.get(os_type, [])
                
                for critical in critical_files:
                    if critical.lower() in path_lower:
                        deleted_critical += 1
                        assessment.availability_findings.append(
                            f"Deleted critical file: {deleted.path}"
                        )
                        a_penalties.append(10)
                        self._add_mitre_mapping('deleted_system_files', deleted.path)
                        break
            
            # Penalty based on deletion ratio
            if len(self.files) > 0:
                deletion_ratio = len(self.deleted_files) / len(self.files)
                if deletion_ratio > 0.3:
                    a_penalties.append(15)
                    assessment.availability_findings.append(
                        f"High deletion ratio: {deletion_ratio:.1%}"
                    )
                elif deletion_ratio > 0.1:
                    a_penalties.append(7)
        
        # Calculate scores
        assessment.confidentiality_score = max(0, 100 - sum(c_penalties))
        assessment.integrity_score = max(0, 100 - sum(i_penalties))
        assessment.availability_score = max(0, 100 - sum(a_penalties))
        
        # Overall score (weighted average)
        assessment.overall_score = (
            assessment.confidentiality_score * 0.35 +
            assessment.integrity_score * 0.35 +
            assessment.availability_score * 0.30
        )
        
        # Determine risk level
        if assessment.overall_score >= 80:
            assessment.risk_level = "low"
        elif assessment.overall_score >= 60:
            assessment.risk_level = "medium"
        elif assessment.overall_score >= 40:
            assessment.risk_level = "high"
        else:
            assessment.risk_level = "critical"
        
        # Generate recommendations
        if assessment.confidentiality_findings:
            assessment.recommendations.append(
                "Review and secure sensitive files with proper access controls"
            )
        if assessment.integrity_findings:
            assessment.recommendations.append(
                "Investigate timestamp anomalies and executables in temp folders"
            )
        if assessment.availability_findings:
            assessment.recommendations.append(
                "Recover deleted files and investigate deletion patterns"
            )
        
        self.cia_assessment = assessment
        logger.info(f"CIA Assessment complete: Score={assessment.overall_score:.1f}, "
                   f"Risk={assessment.risk_level}")
        
        return assessment
    
    def _detect_os_type(self) -> str:
        """Detect OS type from file paths"""
        windows_count = 0
        linux_count = 0
        
        for entry in self.files[:200]:
            path_lower = entry.path.lower()
            
            if 'windows' in path_lower or 'system32' in path_lower:
                windows_count += 1
            if '/etc/' in path_lower or '/usr/' in path_lower or '/home/' in path_lower:
                linux_count += 1
        
        return 'windows' if windows_count > linux_count else 'linux'
    
    def _add_mitre_mapping(self, indicator_type: str, evidence_path: str):
        """Add MITRE ATT&CK mapping"""
        if indicator_type in self.MITRE_INDICATORS:
            mapping = self.MITRE_INDICATORS[indicator_type].copy()
            mapping['evidence'] = evidence_path
            mapping['detected_at'] = datetime.datetime.now().isoformat()
            self.mitre_mappings.append(mapping)
    
    def generate_timeline(self) -> List[Dict]:
        """Generate MAC timeline from file entries"""
        timeline = []
        
        for entry in self.files:
            for ts_type, ts_value in [
                ('created', entry.created_time),
                ('modified', entry.modified_time),
                ('accessed', entry.accessed_time),
                ('changed', entry.changed_time)
            ]:
                if ts_value:
                    timeline.append({
                        'timestamp': ts_value.isoformat(),
                        'type': ts_type,
                        'path': entry.path,
                        'size': entry.size,
                        'deleted': entry.deleted
                    })
        
        timeline.sort(key=lambda x: x['timestamp'])
        return timeline
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get analysis statistics"""
        stats = {
            'partitions': len(self.partitions),
            'total_files': len([f for f in self.files if f.file_type != 'directory']),
            'total_directories': len([f for f in self.files if f.file_type == 'directory']),
            'deleted_files': len(self.deleted_files),
            'total_size': sum(f.size for f in self.files if f.file_type != 'directory'),
            'categories': {},
            'extensions': {}
        }
        
        for entry in self.files:
            if entry.file_type != 'directory':
                # Count by category
                cat = entry.category
                stats['categories'][cat] = stats['categories'].get(cat, 0) + 1
                
                # Count by extension
                ext = entry.extension or '(none)'
                stats['extensions'][ext] = stats['extensions'].get(ext, 0) + 1
        
        stats['total_size_human'] = self._human_readable_size(stats['total_size'])
        
        return stats
    
    def _human_readable_size(self, size: int) -> str:
        """Convert bytes to human-readable format"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} PB"
    
    def close(self):
        """Close the image"""
        if self.img_info and hasattr(self.img_info, 'close'):
            self.img_info.close()
        self.fs_info = None
        self.img_info = None


# ============================================================================
# Report Generator
# ============================================================================

class ReportGenerator:
    """Generate forensic reports in various formats"""
    
    def __init__(self, case: ForensicCase):
        self.case = case
    
    def generate_html_report(self, output_path: str) -> str:
        """Generate HTML forensic report"""
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forensic Report - {self.case.case_id}</title>
    <style>
        :root {{
            --primary: #1a73e8;
            --danger: #dc3545;
            --warning: #ffc107;
            --success: #28a745;
            --dark: #1e1e2e;
            --light: #f8f9fa;
        }}
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background: var(--light);
            color: #333;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{
            background: linear-gradient(135deg, var(--dark), #2d2d44);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 20px;
        }}
        .header h1 {{ margin: 0; font-size: 2em; }}
        .header .subtitle {{ opacity: 0.8; margin-top: 10px; }}
        .section {{
            background: white;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        .section h2 {{
            color: var(--dark);
            border-bottom: 2px solid var(--primary);
            padding-bottom: 10px;
            margin-top: 0;
        }}
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
        }}
        .info-item {{
            background: var(--light);
            padding: 15px;
            border-radius: 8px;
        }}
        .info-item .label {{ font-weight: bold; color: #666; font-size: 0.9em; }}
        .info-item .value {{ font-size: 1.1em; margin-top: 5px; }}
        .cia-scores {{
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 20px;
            text-align: center;
        }}
        .cia-score {{
            padding: 20px;
            border-radius: 10px;
            color: white;
        }}
        .cia-score.confidentiality {{ background: #6366f1; }}
        .cia-score.integrity {{ background: #22c55e; }}
        .cia-score.availability {{ background: #f59e0b; }}
        .cia-score .score {{ font-size: 2.5em; font-weight: bold; }}
        .cia-score .label {{ font-size: 1.1em; opacity: 0.9; }}
        .risk-badge {{
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            text-transform: uppercase;
        }}
        .risk-low {{ background: var(--success); color: white; }}
        .risk-medium {{ background: var(--warning); color: #333; }}
        .risk-high {{ background: #fd7e14; color: white; }}
        .risk-critical {{ background: var(--danger); color: white; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{ background: var(--dark); color: white; }}
        tr:hover {{ background: #f5f5f5; }}
        .finding {{ 
            padding: 10px 15px;
            margin: 5px 0;
            border-left: 4px solid var(--warning);
            background: #fff3cd;
            border-radius: 0 5px 5px 0;
        }}
        .mitre-tag {{
            display: inline-block;
            background: var(--danger);
            color: white;
            padding: 3px 10px;
            border-radius: 15px;
            font-size: 0.85em;
            margin: 2px;
        }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 Digital Forensic Analysis Report</h1>
            <div class="subtitle">Case ID: {self.case.case_id} | Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
        
        <div class="section">
            <h2>📋 Case Information</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="label">Case Name</div>
                    <div class="value">{self.case.case_name}</div>
                </div>
                <div class="info-item">
                    <div class="label">Examiner</div>
                    <div class="value">{self.case.examiner}</div>
                </div>
                <div class="info-item">
                    <div class="label">Analysis Date</div>
                    <div class="value">{self.case.created_at}</div>
                </div>
                <div class="info-item">
                    <div class="label">Image File</div>
                    <div class="value">{os.path.basename(self.case.image_path)}</div>
                </div>
                <div class="info-item">
                    <div class="label">Image Type</div>
                    <div class="value">{self.case.image_type}</div>
                </div>
                <div class="info-item">
                    <div class="label">Image Size</div>
                    <div class="value">{self._human_size(self.case.image_size)}</div>
                </div>
            </div>
        </div>
        
        <div class="section">
            <h2>🔐 Image Verification</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="label">MD5 Hash</div>
                    <div class="value" style="font-family: monospace; font-size: 0.9em;">{self.case.image_hash_md5 or 'Not calculated'}</div>
                </div>
                <div class="info-item">
                    <div class="label">SHA-256 Hash</div>
                    <div class="value" style="font-family: monospace; font-size: 0.9em;">{self.case.image_hash_sha256 or 'Not calculated'}</div>
                </div>
            </div>
        </div>
        
        <div class="section">
            <h2>💾 Partitions Detected</h2>
            <table>
                <tr>
                    <th>#</th>
                    <th>Description</th>
                    <th>File System</th>
                    <th>Size</th>
                    <th>Offset</th>
                </tr>
                {''.join(f'''<tr>
                    <td>{p.index}</td>
                    <td>{p.description}</td>
                    <td>{p.file_system or 'Unknown'}</td>
                    <td>{p.size_human}</td>
                    <td>{p.offset}</td>
                </tr>''' for p in self.case.partitions)}
            </table>
        </div>
        
        <div class="section">
            <h2>📊 Analysis Summary</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="label">Total Files</div>
                    <div class="value">{len([f for f in self.case.files if f.file_type != 'directory'])}</div>
                </div>
                <div class="info-item">
                    <div class="label">Total Directories</div>
                    <div class="value">{len([f for f in self.case.files if f.file_type == 'directory'])}</div>
                </div>
                <div class="info-item">
                    <div class="label">Deleted Files</div>
                    <div class="value" style="color: var(--danger);">{len(self.case.deleted_files)}</div>
                </div>
                <div class="info-item">
                    <div class="label">Total Data Size</div>
                    <div class="value">{self._human_size(sum(f.size for f in self.case.files))}</div>
                </div>
            </div>
        </div>
"""
        
        # CIA Assessment section
        if self.case.cia_assessment:
            cia = self.case.cia_assessment
            risk_class = f"risk-{cia.risk_level}"
            
            html += f"""
        <div class="section">
            <h2>🛡️ CIA Triad Security Assessment</h2>
            <div style="text-align: center; margin-bottom: 20px;">
                <span class="risk-badge {risk_class}">Overall Risk: {cia.risk_level}</span>
                <div style="font-size: 1.5em; margin-top: 10px;">Overall Score: <strong>{cia.overall_score:.1f}/100</strong></div>
            </div>
            <div class="cia-scores">
                <div class="cia-score confidentiality">
                    <div class="score">{cia.confidentiality_score:.0f}</div>
                    <div class="label">Confidentiality</div>
                </div>
                <div class="cia-score integrity">
                    <div class="score">{cia.integrity_score:.0f}</div>
                    <div class="label">Integrity</div>
                </div>
                <div class="cia-score availability">
                    <div class="score">{cia.availability_score:.0f}</div>
                    <div class="label">Availability</div>
                </div>
            </div>
            
            <h3 style="margin-top: 30px;">Findings</h3>
            {''.join(f'<div class="finding">{f}</div>' for f in cia.confidentiality_findings[:10])}
            {''.join(f'<div class="finding">{f}</div>' for f in cia.integrity_findings[:10])}
            {''.join(f'<div class="finding">{f}</div>' for f in cia.availability_findings[:10])}
            
            <h3>Recommendations</h3>
            <ul>
                {''.join(f'<li>{r}</li>' for r in cia.recommendations)}
            </ul>
        </div>
"""
        
        # MITRE ATT&CK section
        if self.case.mitre_mappings:
            html += """
        <div class="section">
            <h2>⚔️ MITRE ATT&CK Mappings</h2>
            <table>
                <tr>
                    <th>Technique ID</th>
                    <th>Technique Name</th>
                    <th>Tactic</th>
                    <th>Evidence</th>
                </tr>
"""
            for mapping in self.case.mitre_mappings[:20]:
                html += f"""
                <tr>
                    <td><span class="mitre-tag">{mapping.get('technique_id', 'N/A')}</span></td>
                    <td>{mapping.get('technique_name', 'N/A')}</td>
                    <td>{mapping.get('tactic', 'N/A')}</td>
                    <td style="font-family: monospace; font-size: 0.85em;">{mapping.get('evidence', 'N/A')[:60]}...</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # Security Analysis Summary section
        spoofed_files = [f for f in self.case.files if f.is_spoofed]
        tampered_files = [f for f in self.case.files if f.is_tampered]
        ads_files = [f for f in self.case.files if f.has_ads]
        
        html += f"""
        <div class="section">
            <h2>🔒 Security Analysis Summary</h2>
            <div class="info-grid">
                <div class="info-item">
                    <div class="label">Spoofed Files Detected</div>
                    <div class="value" style="color: var(--warning); font-weight: bold;">{len(spoofed_files)}</div>
                </div>
                <div class="info-item">
                    <div class="label">Tampered Files Detected</div>
                    <div class="value" style="color: var(--danger); font-weight: bold;">{len(tampered_files)}</div>
                </div>
                <div class="info-item">
                    <div class="label">Files with ADS</div>
                    <div class="value" style="color: #ff9800; font-weight: bold;">{len(ads_files)}</div>
                </div>
                <div class="info-item">
                    <div class="label">Hidden Files</div>
                    <div class="value">{len(self.case.hidden_files)}</div>
                </div>
                <div class="info-item">
                    <div class="label">System Files</div>
                    <div class="value">{len(self.case.system_files)}</div>
                </div>
                <div class="info-item">
                    <div class="label">Total ADS Streams</div>
                    <div class="value">{len(self.case.ads_entries)}</div>
                </div>
            </div>
        </div>
"""
        
        # Spoofed Files Detail section
        if spoofed_files:
            html += """
        <div class="section">
            <h2>⚠️ Spoofed Files (File Type Masquerading)</h2>
            <p style="color: var(--warning); margin-bottom: 15px;">
                <strong>Warning:</strong> These files have extensions that don't match their actual content. 
                This may indicate attempts to evade detection or trick users.
            </p>
            <table>
                <tr>
                    <th>File Path</th>
                    <th>Extension</th>
                    <th>Magic Bytes</th>
                    <th>Spoofing Indicators</th>
                </tr>
"""
            for f in spoofed_files[:50]:  # Limit to first 50
                indicators = '<br>'.join(f.spoofing_indicators[:3])
                html += f"""
                <tr style="background-color: #fff3cd;">
                    <td style="font-family: monospace; font-size: 0.85em;">{f.path[:80]}</td>
                    <td><strong>{f.extension or 'none'}</strong></td>
                    <td style="font-family: monospace; font-size: 0.85em;">{f.magic_bytes or 'N/A'}</td>
                    <td style="font-size: 0.85em;">{indicators}</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # Tampered Files Detail section
        if tampered_files:
            html += """
        <div class="section">
            <h2>🔴 Tampered Files (Timestamp Manipulation)</h2>
            <p style="color: var(--danger); margin-bottom: 15px;">
                <strong>Warning:</strong> These files show signs of timestamp manipulation or suspicious attributes. 
                This may indicate anti-forensic techniques or unauthorized modifications.
            </p>
            <table>
                <tr>
                    <th>File Path</th>
                    <th>Created</th>
                    <th>Modified</th>
                    <th>Tampering Indicators</th>
                </tr>
"""
            for f in tampered_files[:50]:  # Limit to first 50
                indicators = '<br>'.join(f.tampering_indicators[:3])
                created_str = f.created_time.strftime('%Y-%m-%d %H:%M:%S') if f.created_time else 'N/A'
                modified_str = f.modified_time.strftime('%Y-%m-%d %H:%M:%S') if f.modified_time else 'N/A'
                html += f"""
                <tr style="background-color: #f8d7da;">
                    <td style="font-family: monospace; font-size: 0.85em;">{f.path[:80]}</td>
                    <td style="font-size: 0.85em;">{created_str}</td>
                    <td style="font-size: 0.85em;">{modified_str}</td>
                    <td style="font-size: 0.85em;">{indicators}</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # Alternate Data Streams Detail section
        if self.case.ads_entries:
            html += f"""
        <div class="section">
            <h2>💾 Alternate Data Streams (NTFS)</h2>
            <p style="color: #ff9800; margin-bottom: 15px;">
                <strong>Notice:</strong> {len(self.case.ads_entries)} alternate data streams detected. 
                ADS can be used to hide data and may indicate suspicious activity.
            </p>
            <table>
                <tr>
                    <th>Parent File</th>
                    <th>Stream Name</th>
                    <th>Size</th>
                    <th>Parent Inode</th>
                </tr>
"""
            for ads in self.case.ads_entries[:30]:  # Limit to first 30
                html += f"""
                <tr style="background-color: #fff4e5;">
                    <td style="font-family: monospace; font-size: 0.85em;">{ads.parent_path[:70]}</td>
                    <td><strong>{ads.stream_name}</strong></td>
                    <td>{ads.size_human}</td>
                    <td>{ads.parent_inode}</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # Deleted Files Detail section
        if self.case.deleted_files:
            html += f"""
        <div class="section">
            <h2>🗑️ Deleted Files ({len(self.case.deleted_files)} found)</h2>
            <p style="margin-bottom: 15px;">
                Deleted files may contain critical evidence. Recovery may be possible for files listed below.
            </p>
            <table>
                <tr>
                    <th>File Path</th>
                    <th>Size</th>
                    <th>Type</th>
                    <th>Modified Time</th>
                    <th>Recoverable</th>
                </tr>
"""
            for f in self.case.deleted_files[:30]:  # Limit to first 30
                modified_str = f.modified_time.strftime('%Y-%m-%d %H:%M:%S') if f.modified_time else 'N/A'
                html += f"""
                <tr>
                    <td style="font-family: monospace; font-size: 0.85em;">{f.path[:80]}</td>
                    <td>{f.size_human}</td>
                    <td>{f.category}</td>
                    <td style="font-size: 0.85em;">{modified_str}</td>
                    <td>{'Yes' if f.recoverable else 'Partial/No'}</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # File Category Distribution section
        categories = {}
        for f in self.case.files:
            if f.file_type != 'directory':
                categories[f.category] = categories.get(f.category, 0) + 1
        
        if categories:
            html += """
        <div class="section">
            <h2>📁 File Category Distribution</h2>
            <table>
                <tr>
                    <th>Category</th>
                    <th>Count</th>
                    <th>Percentage</th>
                </tr>
"""
            total_files = sum(categories.values())
            for category, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
                percentage = (count / total_files * 100) if total_files > 0 else 0
                html += f"""
                <tr>
                    <td><strong>{category.title()}</strong></td>
                    <td>{count}</td>
                    <td>{percentage:.1f}%</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # MITRE ATT&CK section (existing code)
        if self.case.mitre_mappings:
            html += """
        <div class="section">
            <h2>⚔️ MITRE ATT&CK Mappings</h2>
            <table>
                <tr>
                    <th>Technique ID</th>
                    <th>Technique Name</th>
                    <th>Tactic</th>
                    <th>Evidence</th>
                </tr>
"""
            for mapping in self.case.mitre_mappings[:20]:
                html += f"""
                <tr>
                    <td><span class="mitre-tag">{mapping.get('technique_id', 'N/A')}</span></td>
                    <td>{mapping.get('technique_name', 'N/A')}</td>
                    <td>{mapping.get('tactic', 'N/A')}</td>
                    <td style="font-family: monospace; font-size: 0.85em;">{mapping.get('evidence', 'N/A')[:60]}...</td>
                </tr>
"""
            html += """
            </table>
        </div>
"""
        
        # Footer
        html += f"""
        <div class="footer">
            <p>Generated by DForensics Tool v3 | {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>This report is for authorized use only. Handle with appropriate security measures.</p>
        </div>
    </div>
</body>
</html>
"""
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        
        logger.info(f"HTML report generated: {output_path}")
        return output_path
    
    def generate_csv_report(self, output_path: str) -> str:
        """Generate comprehensive CSV file listing"""
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow([
                'Path', 'Name', 'Size', 'Type', 'Category', 'Extension',
                'Deleted', 'Hidden', 'System', 'Has_ADS',
                'Spoofed', 'Spoofing_Indicators',
                'Tampered', 'Tampering_Indicators',
                'Magic_Bytes',
                'Created', 'Modified', 'Accessed', 'Changed',
                'Inode', 'UID', 'GID', 'Mode',
                'MD5', 'SHA256'
            ])
            
            for entry in self.case.files:
                writer.writerow([
                    entry.path,
                    entry.name,
                    entry.size,
                    entry.file_type,
                    entry.category,
                    entry.extension,
                    'Yes' if entry.deleted else 'No',
                    'Yes' if entry.is_hidden else 'No',
                    'Yes' if entry.is_system else 'No',
                    'Yes' if entry.has_ads else 'No',
                    'Yes' if entry.is_spoofed else 'No',
                    '; '.join(entry.spoofing_indicators) if entry.spoofing_indicators else '',
                    'Yes' if entry.is_tampered else 'No',
                    '; '.join(entry.tampering_indicators) if entry.tampering_indicators else '',
                    entry.magic_bytes or '',
                    entry.created_time.isoformat() if entry.created_time else '',
                    entry.modified_time.isoformat() if entry.modified_time else '',
                    entry.accessed_time.isoformat() if entry.accessed_time else '',
                    entry.changed_time.isoformat() if entry.changed_time else '',
                    entry.inode,
                    entry.uid,
                    entry.gid,
                    entry.mode,
                    entry.md5 or '',
                    entry.sha256 or ''
                ])
        
        logger.info(f"Comprehensive CSV report generated: {output_path}")
        return output_path
    
    def generate_json_report(self, output_path: str) -> str:
        """Generate comprehensive JSON report"""
        # Calculate security statistics
        spoofed_count = len([f for f in self.case.files if f.is_spoofed])
        tampered_count = len([f for f in self.case.files if f.is_tampered])
        ads_count = len([f for f in self.case.files if f.has_ads])
        
        report = {
            'case_info': {
                'case_id': self.case.case_id,
                'case_name': self.case.case_name,
                'examiner': self.case.examiner,
                'created_at': self.case.created_at,
                'image_path': self.case.image_path,
                'image_type': self.case.image_type,
                'image_size': self.case.image_size,
                'image_hash_md5': self.case.image_hash_md5,
                'image_hash_sha256': self.case.image_hash_sha256
            },
            'partitions': [asdict(p) for p in self.case.partitions],
            'statistics': {
                'total_files': len([f for f in self.case.files if f.file_type != 'directory']),
                'total_directories': len([f for f in self.case.files if f.file_type == 'directory']),
                'deleted_files': len(self.case.deleted_files),
                'hidden_files': len(self.case.hidden_files),
                'system_files': len(self.case.system_files),
                'spoofed_files': spoofed_count,
                'tampered_files': tampered_count,
                'files_with_ads': ads_count,
                'total_ads_streams': len(self.case.ads_entries),
                'total_size': sum(f.size for f in self.case.files),
                'total_size_human': self._human_size(sum(f.size for f in self.case.files))
            },
            'security_analysis': {
                'spoofed_files': [
                    {
                        'path': f.path,
                        'name': f.name,
                        'extension': f.extension,
                        'magic_bytes': f.magic_bytes,
                        'indicators': f.spoofing_indicators
                    }
                    for f in self.case.files if f.is_spoofed
                ][:100],  # Limit to 100
                'tampered_files': [
                    {
                        'path': f.path,
                        'name': f.name,
                        'created': f.created_time.isoformat() if f.created_time else None,
                        'modified': f.modified_time.isoformat() if f.modified_time else None,
                        'indicators': f.tampering_indicators
                    }
                    for f in self.case.files if f.is_tampered
                ][:100],  # Limit to 100
                'ads_entries': [asdict(ads) for ads in self.case.ads_entries[:100]]
            },
            'cia_assessment': asdict(self.case.cia_assessment) if self.case.cia_assessment else None,
            'mitre_mappings': self.case.mitre_mappings,
            'files': [asdict(f) for f in self.case.files[:1000]],  # Limit for JSON size
            'deleted_files': [asdict(f) for f in self.case.deleted_files[:500]],
            'generated_at': datetime.datetime.now().isoformat()
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, default=str)
        
        logger.info(f"Comprehensive JSON report generated: {output_path}")
        return output_path
    
    def _human_size(self, size: int) -> str:
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} PB"


# ============================================================================
# Report Generator
# ============================================================================

class ReportGenerator:
    """Generate forensic reports in various formats"""
    
    def __init__(self, case):
        self.case = case
    
    def generate_html_report(self, output_path: str) -> str:
        """Generate HTML forensic report"""
        case = self.case
        
        html_content = self._build_html_report()
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"HTML report generated: {output_path}")
        return output_path
    
    def _build_html_report(self):
        """Build HTML report content"""
        case = self.case
        cia = case.cia_assessment
        
        # Build partitions table rows
        part_rows = ""
        for p in case.partitions:
            part_rows += f"<tr><td>{p.index}</td><td>{p.description}</td><td>{p.file_system or 'Unknown'}</td><td>{p.size_human}</td></tr>"
        
        # Build findings
        findings_html = ""
        if cia:
            for f in cia.confidentiality_findings[:5]:
                findings_html += f'<div class="finding">{f}</div>'
            for f in cia.integrity_findings[:5]:
                findings_html += f'<div class="finding">{f}</div>'
            for f in cia.availability_findings[:5]:
                findings_html += f'<div class="finding">{f}</div>'
        
        # Build MITRE rows
        mitre_rows = ""
        for m in case.mitre_mappings[:10]:
            mitre_rows += f"<tr><td>{m.get('technique_id','')}</td><td>{m.get('technique_name','')}</td><td>{m.get('tactic','')}</td></tr>"
        
        total_files = len([f for f in case.files if f.file_type != 'directory'])
        total_dirs = len([f for f in case.files if f.file_type == 'directory'])
        deleted_count = len(case.deleted_files)
        
        risk_level = cia.risk_level if cia else 'unknown'
        overall_score = cia.overall_score if cia else 0
        c_score = cia.confidentiality_score if cia else 0
        i_score = cia.integrity_score if cia else 0
        a_score = cia.availability_score if cia else 0
        
        return f'''<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Forensic Report - {case.case_id}</title>
<style>
body{{font-family:Arial,sans-serif;margin:20px;background:#f5f5f5;}}
.container{{max-width:1200px;margin:0 auto;}}
.header{{background:#1e1e2e;color:white;padding:30px;border-radius:10px;margin-bottom:20px;}}
.section{{background:white;padding:20px;border-radius:10px;margin-bottom:20px;box-shadow:0 2px 5px rgba(0,0,0,0.1);}}
.section h2{{color:#1e1e2e;border-bottom:2px solid #1a73e8;padding-bottom:10px;}}
.info-grid{{display:grid;grid-template-columns:repeat(3,1fr);gap:15px;}}
.info-item{{background:#f8f9fa;padding:15px;border-radius:8px;}}
.info-item .label{{font-weight:bold;color:#666;}}
.info-item .value{{font-size:1.1em;margin-top:5px;}}
.cia-scores{{display:grid;grid-template-columns:repeat(3,1fr);gap:20px;text-align:center;}}
.cia-score{{padding:20px;border-radius:10px;color:white;}}
.cia-score.c{{background:#6366f1;}}.cia-score.i{{background:#22c55e;}}.cia-score.a{{background:#f59e0b;}}
.cia-score .score{{font-size:2em;font-weight:bold;}}
.risk-badge{{display:inline-block;padding:5px 15px;border-radius:20px;font-weight:bold;text-transform:uppercase;}}
.risk-low{{background:#28a745;color:white;}}.risk-medium{{background:#ffc107;color:#333;}}
.risk-high{{background:#fd7e14;color:white;}}.risk-critical{{background:#dc3545;color:white;}}
table{{width:100%;border-collapse:collapse;}}th,td{{padding:10px;text-align:left;border-bottom:1px solid #ddd;}}
th{{background:#1e1e2e;color:white;}}.finding{{padding:10px;margin:5px 0;border-left:4px solid #ffc107;background:#fff3cd;}}
.footer{{text-align:center;padding:20px;color:#666;}}
</style></head><body>
<div class="container">
<div class="header"><h1>Digital Forensic Analysis Report</h1><p>Case: {case.case_id} | Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p></div>
<div class="section"><h2>Case Information</h2>
<div class="info-grid">
<div class="info-item"><div class="label">Case Name</div><div class="value">{case.case_name}</div></div>
<div class="info-item"><div class="label">Examiner</div><div class="value">{case.examiner}</div></div>
<div class="info-item"><div class="label">Image File</div><div class="value">{os.path.basename(case.image_path)}</div></div>
<div class="info-item"><div class="label">Image Type</div><div class="value">{case.image_type}</div></div>
<div class="info-item"><div class="label">MD5</div><div class="value" style="font-size:0.8em;">{case.image_hash_md5 or 'N/A'}</div></div>
<div class="info-item"><div class="label">SHA256</div><div class="value" style="font-size:0.8em;">{case.image_hash_sha256 or 'N/A'}</div></div>
</div></div>
<div class="section"><h2>Partitions</h2><table><tr><th>#</th><th>Description</th><th>File System</th><th>Size</th></tr>{part_rows}</table></div>
<div class="section"><h2>Analysis Summary</h2>
<div class="info-grid">
<div class="info-item"><div class="label">Total Files</div><div class="value">{total_files}</div></div>
<div class="info-item"><div class="label">Directories</div><div class="value">{total_dirs}</div></div>
<div class="info-item"><div class="label">Deleted Files</div><div class="value" style="color:red;">{deleted_count}</div></div>
</div></div>
<div class="section"><h2>CIA Triad Assessment</h2>
<p style="text-align:center;"><span class="risk-badge risk-{risk_level}">Risk: {risk_level}</span> Score: {overall_score:.1f}/100</p>
<div class="cia-scores">
<div class="cia-score c"><div class="score">{c_score:.0f}</div><div>Confidentiality</div></div>
<div class="cia-score i"><div class="score">{i_score:.0f}</div><div>Integrity</div></div>
<div class="cia-score a"><div class="score">{a_score:.0f}</div><div>Availability</div></div>
</div>
<h3>Findings</h3>{findings_html}</div>
<div class="section"><h2>MITRE ATT&CK Mappings</h2><table><tr><th>Technique</th><th>Name</th><th>Tactic</th></tr>{mitre_rows}</table></div>
<div class="footer">Generated by DForensics Tool v3</div>
</div></body></html>'''
    
    def generate_csv_report(self, output_path: str) -> str:
        """Generate CSV file listing"""
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Path', 'Name', 'Size', 'Type', 'Category', 'Deleted', 'Created', 'Modified', 'Inode'])
            
            for entry in self.case.files:
                writer.writerow([
                    entry.path, entry.name, entry.size, entry.file_type, entry.category,
                    entry.deleted, 
                    entry.created_time.isoformat() if entry.created_time else '',
                    entry.modified_time.isoformat() if entry.modified_time else '',
                    entry.inode
                ])
        
        logger.info(f"CSV report generated: {output_path}")
        return output_path
    
    def generate_json_report(self, output_path: str) -> str:
        """Generate JSON report"""
        report = {
            'case_info': {
                'case_id': self.case.case_id,
                'case_name': self.case.case_name,
                'examiner': self.case.examiner,
                'image_path': self.case.image_path,
                'image_hash_md5': self.case.image_hash_md5,
                'image_hash_sha256': self.case.image_hash_sha256
            },
            'partitions': [asdict(p) for p in self.case.partitions],
            'statistics': {
                'total_files': len([f for f in self.case.files if f.file_type != 'directory']),
                'deleted_files': len(self.case.deleted_files)
            },
            'cia_assessment': asdict(self.case.cia_assessment) if self.case.cia_assessment else None,
            'mitre_mappings': self.case.mitre_mappings
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, default=str)
        
        logger.info(f"JSON report generated: {output_path}")
        return output_path


# ============================================================================
# Background Analysis Worker Thread
# ============================================================================

class AnalysisWorker(QThread):
    """Background worker for disk image analysis with detailed progress"""
    progress = Signal(int, str)  # progress percentage, message
    detailed_progress = Signal(str)  # detailed status message
    finished = Signal(object)  # ForensicCase object
    error = Signal(str)
    
    def __init__(self, image_path: str, case_info: dict):
        super().__init__()
        self.image_path = image_path
        self.case_info = case_info
        self.analyzer = None
        self.selected_partition = 0
        self.start_time = None
    
    def set_partition(self, index: int):
        self.selected_partition = index
    
    def _format_size(self, size_bytes):
        """Format size in human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.2f} PB"
    
    def _format_time(self, seconds):
        """Format time duration"""
        if seconds < 60:
            return f"{seconds:.0f}s"
        elif seconds < 3600:
            return f"{seconds//60:.0f}m {seconds%60:.0f}s"
        else:
            return f"{seconds//3600:.0f}h {(seconds%3600)//60:.0f}m"
    
    def run(self):
        try:
            self.start_time = time.time()
            image_size = Path(self.image_path).stat().st_size
            image_size_str = self._format_size(image_size)
            
            self.progress.emit(2, f"Loading image: {os.path.basename(self.image_path)}")
            self.detailed_progress.emit(f"📂 Image: {os.path.basename(self.image_path)}\n"
                                        f"📊 Size: {image_size_str}\n"
                                        f"⏳ Starting analysis...")
            
            self.progress.emit(5, f"Opening disk image ({image_size_str})...")
            self.analyzer = DiskImageAnalyzer(self.image_path)
            self.analyzer.open_image()
            
            elapsed = time.time() - self.start_time
            self.detailed_progress.emit(f"✅ Image opened in {self._format_time(elapsed)}\n"
                                        f"🔍 Detecting partitions...")
            
            self.progress.emit(10, "Detecting partitions...")
            partitions = self.analyzer.detect_partitions()
            
            if not partitions:
                self.error.emit("No partitions found in image")
                return
            
            partition_info = "\n".join([f"  • {p.description} ({p.file_system or 'Unknown'}) - {p.size_human}" 
                                       for p in partitions])
            self.detailed_progress.emit(f"✅ Found {len(partitions)} partitions:\n{partition_info}")
            
            self.progress.emit(15, f"Found {len(partitions)} partitions")
            
            # Auto-select best partition if not explicitly set
            best_partition_idx = 0
            best_partition_score = -1
            
            for idx, part in enumerate(partitions):
                score = 0
                if part.file_system and part.file_system != 'Unknown':
                    score += 1000
                score += part.size // (1024 * 1024)
                
                if score > best_partition_score:
                    best_partition_score = score
                    best_partition_idx = idx
            
            partition_to_use = self.selected_partition if self.selected_partition < len(partitions) else best_partition_idx
            selected_part = partitions[partition_to_use]
            
            self.progress.emit(18, f"Selecting partition: {selected_part.description}")
            self.detailed_progress.emit(f"🎯 Selected partition: {selected_part.description}\n"
                                        f"   File System: {selected_part.file_system or 'Unknown'}\n"
                                        f"   Size: {selected_part.size_human}")
            
            logger.info(f"Auto-selected partition {partition_to_use}: {selected_part.description}")
            
            self.analyzer.select_partition(partition_to_use)
            
            self.progress.emit(20, "Scanning file system (this may take a while for large images)...")
            self.detailed_progress.emit(f"🔍 Scanning file system...\n"
                                        f"   This may take several minutes for large images.\n"
                                        f"   Estimated time for {image_size_str}: {self._estimate_scan_time(image_size)}")
            
            scan_start = time.time()
            file_count = [0]  # Use list to allow modification in nested function
            
            def progress_cb(count):
                file_count[0] = count
                elapsed_scan = time.time() - scan_start
                rate = count / elapsed_scan if elapsed_scan > 0 else 0
                pct = min(20 + int((count / 10000) * 50), 70)
                self.progress.emit(pct, f"Scanned {count} files ({rate:.0f} files/sec)...")
                
                if count % 500 == 0:
                    self.detailed_progress.emit(f"📁 Scanning files: {count} found\n"
                                               f"   Rate: {rate:.0f} files/second\n"
                                               f"   Elapsed: {self._format_time(elapsed_scan)}")
            
            self.analyzer.scan_files(
                recursive=True,
                include_deleted=True,
                progress_callback=progress_cb
            )
            
            scan_elapsed = time.time() - scan_start
            total_files = len(self.analyzer.files)
            deleted_count = len(self.analyzer.deleted_files)
            hidden_count = len(self.analyzer.hidden_files)
            
            self.detailed_progress.emit(f"✅ File scan complete in {self._format_time(scan_elapsed)}\n"
                                        f"   📄 Total files: {total_files}\n"
                                        f"   🗑️ Deleted files: {deleted_count}\n"
                                        f"   👁️ Hidden files: {hidden_count}\n"
                                        f"   💾 ADS entries: {len(self.analyzer.ads_entries)}")
            
            self.progress.emit(72, "Analyzing security indicators...")
            self.detailed_progress.emit(f"🔒 Performing security analysis...\n"
                                        f"   Checking for spoofed files...\n"
                                        f"   Checking for tampered files...\n"
                                        f"   Mapping to MITRE ATT&CK...")
            
            self.progress.emit(75, "Performing CIA Triad assessment...")
            cia = self.analyzer.perform_cia_assessment()
            
            self.detailed_progress.emit(f"🛡️ CIA Assessment complete:\n"
                                        f"   Confidentiality: {cia.confidentiality_score:.0f}/100\n"
                                        f"   Integrity: {cia.integrity_score:.0f}/100\n"
                                        f"   Availability: {cia.availability_score:.0f}/100\n"
                                        f"   Overall Risk: {cia.risk_level.upper()}")
            
            self.progress.emit(80, f"Calculating image hash ({image_size_str})...")
            self.detailed_progress.emit(f"🔐 Calculating image hashes...\n"
                                        f"   MD5 and SHA-256\n"
                                        f"   Image size: {image_size_str}\n"
                                        f"   This may take a few minutes...")
            
            hash_start = time.time()
            
            # Hash progress allocation: 15% of total progress (from 80% to 95%)
            HASH_PROGRESS_WEIGHT = 0.15
            
            def hash_progress(pct):
                self.progress.emit(80 + int(pct * HASH_PROGRESS_WEIGHT), f"Hashing: {pct}%")
            
            hashes = self.analyzer.calculate_image_hash(['MD5', 'SHA256'], progress_callback=hash_progress)
            
            hash_elapsed = time.time() - hash_start
            self.detailed_progress.emit(f"✅ Hash calculation complete in {self._format_time(hash_elapsed)}\n"
                                        f"   MD5: {hashes.get('MD5', 'N/A')[:16]}...\n"
                                        f"   SHA256: {hashes.get('SHA256', 'N/A')[:16]}...")
            
            self.progress.emit(95, "Building case data...")
            self.detailed_progress.emit(f"📋 Finalizing case data...\n"
                                        f"   Generating threat classifications...\n"
                                        f"   Compiling MITRE mappings...")
            
            # Create forensic case
            case = ForensicCase(
                case_id=self.case_info.get('case_id', f"CASE-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"),
                case_name=self.case_info.get('case_name', 'Forensic Analysis'),
                examiner=self.case_info.get('examiner', 'Unknown'),
                created_at=datetime.datetime.now().isoformat(),
                image_path=self.image_path,
                image_type=Path(self.image_path).suffix.upper().lstrip('.'),
                image_size=image_size,
                image_hash_md5=hashes.get('MD5', ''),
                image_hash_sha256=hashes.get('SHA256', ''),
                partitions=self.analyzer.partitions,
                files=self.analyzer.files,
                deleted_files=self.analyzer.deleted_files,
                hidden_files=self.analyzer.hidden_files,
                system_files=self.analyzer.system_files,
                ads_entries=self.analyzer.ads_entries,
                cia_assessment=cia,
                mitre_mappings=self.analyzer.mitre_mappings
            )
            
            total_elapsed = time.time() - self.start_time
            self.progress.emit(100, "Analysis complete!")
            self.detailed_progress.emit(f"✅ ANALYSIS COMPLETE!\n"
                                        f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                                        f"📊 Total time: {self._format_time(total_elapsed)}\n"
                                        f"📁 Files analyzed: {total_files}\n"
                                        f"🗑️ Deleted files: {deleted_count}\n"
                                        f"⚠️ Security findings: {len(self.analyzer.mitre_mappings)}\n"
                                        f"🛡️ Risk level: {cia.risk_level.upper()}")
            
            self.finished.emit(case)
            
        except Exception as e:
            logger.error(f"Analysis error: {e}")
            self.error.emit(str(e))
    
    def _estimate_scan_time(self, image_size):
        """Estimate scan time based on image size"""
        gb = image_size / (1024 * 1024 * 1024)
        if gb < 1:
            return "< 1 minute"
        elif gb < 5:
            return "1-3 minutes"
        elif gb < 20:
            return "3-10 minutes"
        elif gb < 100:
            return "10-30 minutes"
        else:
            return "30+ minutes"


class HashWorker(QThread):
    """Background worker for hash calculation"""
    progress = Signal(int)
    finished = Signal(dict)
    error = Signal(str)
    
    def __init__(self, file_path: str, algorithms: list):
        super().__init__()
        self.file_path = file_path
        self.algorithms = algorithms
    
    def run(self):
        try:
            hashers = {}
            for algo in self.algorithms:
                if algo == 'MD5':
                    hashers['MD5'] = hashlib.md5()
                elif algo == 'SHA1':
                    hashers['SHA1'] = hashlib.sha1()
                elif algo == 'SHA256':
                    hashers['SHA256'] = hashlib.sha256()
            
            total_size = os.path.getsize(self.file_path)
            bytes_read = 0
            chunk_size = 64 * 1024 * 1024
            
            with open(self.file_path, 'rb') as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    for h in hashers.values():
                        h.update(chunk)
                    bytes_read += len(chunk)
                    self.progress.emit(int((bytes_read / total_size) * 100))
            
            result = {algo: h.hexdigest() for algo, h in hashers.items()}
            self.finished.emit(result)
            
        except Exception as e:
            self.error.emit(str(e))


# ============================================================================
# Main GUI Application
# ============================================================================

class DForensicsMainWindow(QMainWindow):
    """Main application window for DForensics Tool"""
    
    def __init__(self):
        super().__init__()
        self.case = None
        self.analyzer = None
        self.worker = None
        self.dark_mode = True
        
        self.init_ui()
        self.apply_theme()
    
    def init_ui(self):
        """Initialize the user interface"""
        self.setWindowTitle("DForensics Tool v3 - Disk Forensic Analysis System")
        self.setMinimumSize(1400, 900)
        
        # Central widget
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Create menu bar
        self.create_menu_bar()
        
        # Create toolbar
        self.create_toolbar()
        
        # Main splitter
        splitter = QSplitter(Qt.Horizontal)
        layout.addWidget(splitter)
        
        # Left panel - Navigation tree with progress area
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(5, 5, 5, 5)
        
        nav_label = QLabel("🔍 Evidence Navigator")
        nav_label.setStyleSheet("font-weight: bold; font-size: 14px; padding: 10px; background-color: #2d2d44; color: white; border-radius: 5px;")
        left_layout.addWidget(nav_label)
        
        # Progress/Status area (shown during analysis)
        self.progress_panel = QGroupBox("📊 Analysis Progress")
        progress_panel_layout = QVBoxLayout(self.progress_panel)
        
        self.progress_detail_text = QTextEdit()
        self.progress_detail_text.setReadOnly(True)
        self.progress_detail_text.setMaximumHeight(150)
        self.progress_detail_text.setFont(QFont("Courier New", 9))
        self.progress_detail_text.setText("Ready to analyze. Open a disk image to begin.")
        progress_panel_layout.addWidget(self.progress_detail_text)
        
        self.progress_panel.setVisible(True)
        left_layout.addWidget(self.progress_panel)
        
        self.nav_tree = QTreeWidget()
        self.nav_tree.setHeaderLabels(["Name", "Type", "Count"])
        self.nav_tree.setColumnWidth(0, 180)
        self.nav_tree.setColumnWidth(1, 80)
        self.nav_tree.itemClicked.connect(self.on_nav_item_clicked)
        self.nav_tree.itemDoubleClicked.connect(self.on_nav_item_double_clicked)
        left_layout.addWidget(self.nav_tree)
        
        splitter.addWidget(left_panel)
        
        # Middle panel - Tabs
        middle_panel = QTabWidget()
        self.main_tabs = middle_panel  # Store reference for navigation
        
        # Overview tab
        self.overview_tab = QWidget()
        self.create_overview_tab()
        middle_panel.addTab(self.overview_tab, "📋 Overview")
        
        # Files tab
        self.files_tab = QWidget()
        self.create_files_tab()
        middle_panel.addTab(self.files_tab, "📂 Files")
        
        # Deleted Files tab
        self.deleted_tab = QWidget()
        self.create_deleted_tab()
        middle_panel.addTab(self.deleted_tab, "🗑️ Deleted")
        
        # Hidden/System Files tab
        self.hidden_tab = QWidget()
        self.create_hidden_tab()
        middle_panel.addTab(self.hidden_tab, "👁️ Hidden/System")
        
        # Alternate Data Streams tab
        self.ads_tab = QWidget()
        self.create_ads_tab()
        middle_panel.addTab(self.ads_tab, "💾 ADS")
        
        # CIA Assessment tab
        self.cia_tab = QWidget()
        self.create_cia_tab()
        middle_panel.addTab(self.cia_tab, "🛡️ CIA Assessment")
        
        # MITRE ATT&CK tab
        self.mitre_tab = QWidget()
        self.create_mitre_tab()
        middle_panel.addTab(self.mitre_tab, "⚔️ MITRE ATT&CK")
        
        # Threat Classification tab (NEW)
        self.threat_tab = QWidget()
        self.create_threat_tab()
        middle_panel.addTab(self.threat_tab, "🎯 Threats")
        
        # Timeline tab
        self.timeline_tab = QWidget()
        self.create_timeline_tab()
        middle_panel.addTab(self.timeline_tab, "📅 Timeline")
        
        splitter.addWidget(middle_panel)
        
        # Right panel - File Details (Always visible)
        self.create_file_details_panel()
        splitter.addWidget(self.file_details_panel)
        
        splitter.setSizes([280, 720, 400])
        
        # Status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready - Open a disk image to begin analysis")
        
        # Progress bar in status
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(300)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.hide()
        self.status_bar.addPermanentWidget(self.progress_bar)
    
    def create_menu_bar(self):
        """Create the menu bar"""
        menubar = self.menuBar()
        
        # File menu
        file_menu = menubar.addMenu("File")
        
        open_action = QAction("Open Disk Image...", self)
        open_action.setShortcut(QKeySequence.Open)
        open_action.triggered.connect(self.open_image)
        file_menu.addAction(open_action)
        
        file_menu.addSeparator()
        
        export_menu = file_menu.addMenu("Export Report")
        export_html = QAction("HTML Report", self)
        export_html.triggered.connect(lambda: self.export_report('html'))
        export_menu.addAction(export_html)
        
        export_csv = QAction("CSV File List", self)
        export_csv.triggered.connect(lambda: self.export_report('csv'))
        export_menu.addAction(export_csv)
        
        export_json = QAction("JSON Report", self)
        export_json.triggered.connect(lambda: self.export_report('json'))
        export_menu.addAction(export_json)
        
        file_menu.addSeparator()
        
        exit_action = QAction("Exit", self)
        exit_action.setShortcut(QKeySequence.Quit)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # View menu
        view_menu = menubar.addMenu("View")
        
        theme_action = QAction("Toggle Dark/Light Theme", self)
        theme_action.triggered.connect(self.toggle_theme)
        view_menu.addAction(theme_action)
        
        # Analysis menu
        analysis_menu = menubar.addMenu("Analysis")
        
        cia_action = QAction("Run CIA Assessment", self)
        cia_action.triggered.connect(self.run_cia_assessment)
        analysis_menu.addAction(cia_action)
        
        hash_action = QAction("Calculate Image Hash", self)
        hash_action.triggered.connect(self.calculate_hash)
        analysis_menu.addAction(hash_action)
        
        # Help menu
        help_menu = menubar.addMenu("Help")
        
        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)
    
    def create_toolbar(self):
        """Create the toolbar"""
        toolbar = QToolBar("Main Toolbar")
        toolbar.setIconSize(QSize(24, 24))
        self.addToolBar(toolbar)
        
        open_btn = QPushButton("Open Image")
        open_btn.clicked.connect(self.open_image)
        toolbar.addWidget(open_btn)
        
        toolbar.addSeparator()
        
        export_btn = QPushButton("Export Report")
        export_btn.clicked.connect(lambda: self.export_report('html'))
        toolbar.addWidget(export_btn)
        
        toolbar.addSeparator()
        
        theme_btn = QPushButton("Toggle Theme")
        theme_btn.clicked.connect(self.toggle_theme)
        toolbar.addWidget(theme_btn)
    
    def create_overview_tab(self):
        """Create the overview tab with scroll area for all content"""
        layout = QVBoxLayout(self.overview_tab)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Create scroll area for all overview content
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        scroll_layout.setContentsMargins(10, 10, 10, 10)
        
        # Case info group
        case_group = QGroupBox("📋 Case Information")
        case_layout = QFormLayout(case_group)
        
        self.case_id_label = QLabel("N/A")
        self.case_name_label = QLabel("N/A")
        self.examiner_label = QLabel("N/A")
        self.image_path_label = QLabel("N/A")
        self.image_size_label = QLabel("N/A")
        self.image_type_label = QLabel("N/A")
        
        case_layout.addRow("Case ID:", self.case_id_label)
        case_layout.addRow("Case Name:", self.case_name_label)
        case_layout.addRow("Examiner:", self.examiner_label)
        case_layout.addRow("Image Path:", self.image_path_label)
        case_layout.addRow("Image Size:", self.image_size_label)
        case_layout.addRow("Image Type:", self.image_type_label)
        
        scroll_layout.addWidget(case_group)
        
        # Hash info group
        hash_group = QGroupBox("🔐 Image Verification")
        hash_layout = QFormLayout(hash_group)
        
        self.md5_label = QLabel("Not calculated")
        self.sha256_label = QLabel("Not calculated")
        
        hash_layout.addRow("MD5:", self.md5_label)
        hash_layout.addRow("SHA-256:", self.sha256_label)
        
        scroll_layout.addWidget(hash_group)
        
        # Statistics group
        stats_group = QGroupBox("📊 Analysis Statistics")
        stats_layout = QGridLayout(stats_group)
        
        self.total_files_label = QLabel("0")
        self.total_dirs_label = QLabel("0")
        self.deleted_files_label = QLabel("0")
        self.total_size_label = QLabel("0 B")
        
        stats_layout.addWidget(QLabel("Total Files:"), 0, 0)
        stats_layout.addWidget(self.total_files_label, 0, 1)
        stats_layout.addWidget(QLabel("Total Directories:"), 0, 2)
        stats_layout.addWidget(self.total_dirs_label, 0, 3)
        stats_layout.addWidget(QLabel("Deleted Files:"), 1, 0)
        stats_layout.addWidget(self.deleted_files_label, 1, 1)
        stats_layout.addWidget(QLabel("Total Size:"), 1, 2)
        stats_layout.addWidget(self.total_size_label, 1, 3)
        
        scroll_layout.addWidget(stats_group)
        
        # Security Findings group (new)
        security_group = QGroupBox("🔒 Security Findings Summary")
        security_layout = QGridLayout(security_group)
        
        self.hidden_count_label = QLabel("0")
        self.system_count_label = QLabel("0")
        self.spoofed_count_label = QLabel("0")
        self.tampered_count_label = QLabel("0")
        self.ads_count_label = QLabel("0")
        self.mitre_count_overview_label = QLabel("0")
        
        security_layout.addWidget(QLabel("Hidden Files:"), 0, 0)
        security_layout.addWidget(self.hidden_count_label, 0, 1)
        security_layout.addWidget(QLabel("System Files:"), 0, 2)
        security_layout.addWidget(self.system_count_label, 0, 3)
        security_layout.addWidget(QLabel("Spoofed Files:"), 1, 0)
        self.spoofed_count_label.setStyleSheet("color: #ff9800; font-weight: bold;")
        security_layout.addWidget(self.spoofed_count_label, 1, 1)
        security_layout.addWidget(QLabel("Tampered Files:"), 1, 2)
        self.tampered_count_label.setStyleSheet("color: #dc3545; font-weight: bold;")
        security_layout.addWidget(self.tampered_count_label, 1, 3)
        security_layout.addWidget(QLabel("ADS Streams:"), 2, 0)
        self.ads_count_label.setStyleSheet("color: #ff9800;")
        security_layout.addWidget(self.ads_count_label, 2, 1)
        security_layout.addWidget(QLabel("MITRE Mappings:"), 2, 2)
        security_layout.addWidget(self.mitre_count_overview_label, 2, 3)
        
        scroll_layout.addWidget(security_group)
        
        # Partitions table
        part_group = QGroupBox("💾 Partitions")
        part_layout = QVBoxLayout(part_group)
        
        self.partitions_table = QTableWidget()
        self.partitions_table.setColumnCount(4)
        self.partitions_table.setHorizontalHeaderLabels(["#", "Description", "File System", "Size"])
        self.partitions_table.horizontalHeader().setStretchLastSection(True)
        part_layout.addWidget(self.partitions_table)
        
        scroll_layout.addWidget(part_group)
        
        # Quick CIA Summary (new)
        cia_summary_group = QGroupBox("🛡️ CIA Triad Quick Summary")
        cia_summary_layout = QHBoxLayout(cia_summary_group)
        
        self.overview_cia_c = QLabel("C: --")
        self.overview_cia_c.setStyleSheet("font-size: 16px; font-weight: bold; color: #6366f1; padding: 10px;")
        self.overview_cia_i = QLabel("I: --")
        self.overview_cia_i.setStyleSheet("font-size: 16px; font-weight: bold; color: #22c55e; padding: 10px;")
        self.overview_cia_a = QLabel("A: --")
        self.overview_cia_a.setStyleSheet("font-size: 16px; font-weight: bold; color: #f59e0b; padding: 10px;")
        self.overview_risk = QLabel("Risk: --")
        self.overview_risk.setStyleSheet("font-size: 16px; font-weight: bold; padding: 10px;")
        
        cia_summary_layout.addWidget(self.overview_cia_c)
        cia_summary_layout.addWidget(self.overview_cia_i)
        cia_summary_layout.addWidget(self.overview_cia_a)
        cia_summary_layout.addWidget(self.overview_risk)
        cia_summary_layout.addStretch()
        
        scroll_layout.addWidget(cia_summary_group)
        
        scroll_layout.addStretch()
        scroll.setWidget(scroll_widget)
        layout.addWidget(scroll)
    
    def create_files_tab(self):
        """Create the files tab"""
        layout = QVBoxLayout(self.files_tab)
        
        # Search and filter bar
        search_layout = QHBoxLayout()
        search_layout.addWidget(QLabel("🔍 Search:"))
        self.file_search = QLineEdit()
        self.file_search.setPlaceholderText("Filter files by name or path...")
        self.file_search.textChanged.connect(self.filter_files)
        search_layout.addWidget(self.file_search)
        
        # Category filter
        search_layout.addWidget(QLabel("Category:"))
        self.category_filter = QComboBox()
        self.category_filter.addItem("All Categories", "all")
        self.category_filter.addItem("📄 Documents", "documents")
        self.category_filter.addItem("🖼️ Images", "images")
        self.category_filter.addItem("🎬 Videos", "videos")
        self.category_filter.addItem("🎵 Audio", "audio")
        self.category_filter.addItem("📦 Archives", "archives")
        self.category_filter.addItem("⚙️ Executables", "executables")
        self.category_filter.addItem("🗄️ Databases", "databases")
        self.category_filter.addItem("📧 Emails", "emails")
        self.category_filter.addItem("🌐 Web", "web")
        self.category_filter.addItem("🔧 System", "system")
        self.category_filter.addItem("📎 Other", "other")
        self.category_filter.currentIndexChanged.connect(self.filter_files_by_category)
        search_layout.addWidget(self.category_filter)
        
        # Quick filters
        self.show_deleted_only = QCheckBox("Deleted Only")
        self.show_deleted_only.stateChanged.connect(self.filter_files_by_category)
        search_layout.addWidget(self.show_deleted_only)
        
        self.show_spoofed_only = QCheckBox("Spoofed Only")
        self.show_spoofed_only.stateChanged.connect(self.filter_files_by_category)
        search_layout.addWidget(self.show_spoofed_only)
        
        self.show_tampered_only = QCheckBox("Tampered Only")
        self.show_tampered_only.stateChanged.connect(self.filter_files_by_category)
        search_layout.addWidget(self.show_tampered_only)
        
        self.show_ads_only = QCheckBox("Has ADS")
        self.show_ads_only.stateChanged.connect(self.filter_files_by_category)
        search_layout.addWidget(self.show_ads_only)
        
        layout.addLayout(search_layout)
        
        # File count label
        self.files_count_label = QLabel("Files: 0 shown")
        self.files_count_label.setStyleSheet("color: #888; padding: 5px;")
        layout.addWidget(self.files_count_label)
        
        # Files table with more columns including ADS indicator
        self.files_table = QTableWidget()
        self.files_table.setColumnCount(12)
        self.files_table.setHorizontalHeaderLabels([
            "Name", "Path", "Size", "Type", "Created", "Modified", 
            "Category", "Deleted", "ADS", "Spoofed", "Tampered", "Inode"
        ])
        self.files_table.horizontalHeader().setStretchLastSection(True)
        self.files_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.files_table.setSortingEnabled(True)
        self.files_table.itemSelectionChanged.connect(self.on_file_selected)
        # Set column widths
        self.files_table.setColumnWidth(0, 200)  # Name
        self.files_table.setColumnWidth(1, 300)  # Path
        self.files_table.setColumnWidth(2, 80)   # Size
        self.files_table.setColumnWidth(3, 60)   # Type
        self.files_table.setColumnWidth(4, 130)  # Created
        self.files_table.setColumnWidth(5, 130)  # Modified
        self.files_table.setColumnWidth(6, 80)   # Category
        self.files_table.setColumnWidth(7, 60)   # Deleted
        self.files_table.setColumnWidth(8, 60)   # ADS
        self.files_table.setColumnWidth(9, 70)   # Spoofed
        self.files_table.setColumnWidth(10, 70)  # Tampered
        self.files_table.setColumnWidth(11, 80)  # Inode
        layout.addWidget(self.files_table)
    
    def create_deleted_tab(self):
        """Create the deleted files tab"""
        layout = QVBoxLayout(self.deleted_tab)
        
        info_label = QLabel("Deleted files detected in the disk image (potentially recoverable)")
        info_label.setStyleSheet("color: #ff6b6b; font-weight: bold; padding: 10px;")
        layout.addWidget(info_label)
        
        # Add recover button
        toolbar_layout = QHBoxLayout()
        self.recover_btn = QPushButton("Recover Selected File")
        self.recover_btn.clicked.connect(self.recover_selected_deleted_file)
        toolbar_layout.addWidget(self.recover_btn)
        toolbar_layout.addStretch()
        layout.addLayout(toolbar_layout)
        
        self.deleted_table = QTableWidget()
        self.deleted_table.setColumnCount(6)
        self.deleted_table.setHorizontalHeaderLabels(["Name", "Path", "Size", "Type", "Deleted Time", "Recoverable"])
        self.deleted_table.horizontalHeader().setStretchLastSection(True)
        self.deleted_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.deleted_table.itemSelectionChanged.connect(self.on_deleted_file_selected)
        layout.addWidget(self.deleted_table)
    
    def create_cia_tab(self):
        """Create the CIA assessment tab with scroll area"""
        main_layout = QVBoxLayout(self.cia_tab)
        main_layout.setContentsMargins(0, 0, 0, 0)
        
        # Create scroll area
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        
        scroll_widget = QWidget()
        layout = QVBoxLayout(scroll_widget)
        layout.setContentsMargins(10, 10, 10, 10)
        
        # Scores
        scores_group = QGroupBox("🛡️ CIA Triad Scores")
        scores_layout = QHBoxLayout(scores_group)
        
        self.c_score_label = QLabel("--")
        self.c_score_label.setAlignment(Qt.AlignCenter)
        self.c_score_label.setStyleSheet("font-size: 36px; font-weight: bold; color: #6366f1;")
        
        self.i_score_label = QLabel("--")
        self.i_score_label.setAlignment(Qt.AlignCenter)
        self.i_score_label.setStyleSheet("font-size: 36px; font-weight: bold; color: #22c55e;")
        
        self.a_score_label = QLabel("--")
        self.a_score_label.setAlignment(Qt.AlignCenter)
        self.a_score_label.setStyleSheet("font-size: 36px; font-weight: bold; color: #f59e0b;")
        
        c_frame = QFrame()
        c_layout = QVBoxLayout(c_frame)
        c_layout.addWidget(self.c_score_label)
        c_layout.addWidget(QLabel("Confidentiality"))
        scores_layout.addWidget(c_frame)
        
        i_frame = QFrame()
        i_layout = QVBoxLayout(i_frame)
        i_layout.addWidget(self.i_score_label)
        i_layout.addWidget(QLabel("Integrity"))
        scores_layout.addWidget(i_frame)
        
        a_frame = QFrame()
        a_layout = QVBoxLayout(a_frame)
        a_layout.addWidget(self.a_score_label)
        a_layout.addWidget(QLabel("Availability"))
        scores_layout.addWidget(a_frame)
        
        layout.addWidget(scores_group)
        
        # Overall score
        overall_group = QGroupBox("Overall Assessment")
        overall_layout = QHBoxLayout(overall_group)
        
        self.overall_score_label = QLabel("--")
        self.overall_score_label.setStyleSheet("font-size: 48px; font-weight: bold;")
        overall_layout.addWidget(self.overall_score_label)
        
        self.risk_label = QLabel("UNKNOWN")
        self.risk_label.setStyleSheet("font-size: 24px; font-weight: bold; padding: 10px 20px; border-radius: 10px;")
        overall_layout.addWidget(self.risk_label)
        
        layout.addWidget(overall_group)
        
        # Findings
        findings_group = QGroupBox("📋 Security Findings")
        findings_layout = QVBoxLayout(findings_group)
        self.findings_text = QTextEdit()
        self.findings_text.setReadOnly(True)
        self.findings_text.setMinimumHeight(300)
        findings_layout.addWidget(self.findings_text)
        layout.addWidget(findings_group)
        
        layout.addStretch()
        scroll.setWidget(scroll_widget)
        main_layout.addWidget(scroll)
    
    def create_mitre_tab(self):
        """Create the MITRE ATT&CK tab"""
        layout = QVBoxLayout(self.mitre_tab)
        
        # Header with description
        header_widget = QWidget()
        header_layout = QVBoxLayout(header_widget)
        
        info_label = QLabel("⚔️ MITRE ATT&CK Framework Mappings")
        info_label.setStyleSheet("font-weight: bold; font-size: 14px; padding: 10px;")
        header_layout.addWidget(info_label)
        
        desc_label = QLabel("Detected threat indicators mapped to MITRE ATT&CK techniques. "
                           "This shows potential adversary tactics, techniques, and procedures (TTPs) found during analysis.")
        desc_label.setWordWrap(True)
        desc_label.setStyleSheet("padding: 5px 10px; color: #888;")
        header_layout.addWidget(desc_label)
        
        layout.addWidget(header_widget)
        
        # Statistics panel
        stats_widget = QWidget()
        stats_layout = QHBoxLayout(stats_widget)
        stats_layout.setContentsMargins(10, 5, 10, 5)
        
        self.mitre_count_label = QLabel("Total Mappings: 0")
        self.mitre_count_label.setStyleSheet("font-weight: bold; padding: 5px;")
        stats_layout.addWidget(self.mitre_count_label)
        
        self.mitre_tactics_label = QLabel("Tactics: 0")
        self.mitre_tactics_label.setStyleSheet("padding: 5px;")
        stats_layout.addWidget(self.mitre_tactics_label)
        
        self.mitre_techniques_label = QLabel("Techniques: 0")
        self.mitre_techniques_label.setStyleSheet("padding: 5px;")
        stats_layout.addWidget(self.mitre_techniques_label)
        
        stats_layout.addStretch()
        layout.addWidget(stats_widget)
        
        # MITRE table
        self.mitre_table = QTableWidget()
        self.mitre_table.setColumnCount(5)
        self.mitre_table.setHorizontalHeaderLabels(["Technique ID", "Technique Name", "Tactic", "Evidence", "Detected At"])
        self.mitre_table.horizontalHeader().setStretchLastSection(True)
        self.mitre_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.mitre_table.setSortingEnabled(True)
        
        # Set column widths
        self.mitre_table.setColumnWidth(0, 100)  # Technique ID
        self.mitre_table.setColumnWidth(1, 250)  # Technique Name
        self.mitre_table.setColumnWidth(2, 120)  # Tactic
        self.mitre_table.setColumnWidth(3, 300)  # Evidence
        
        layout.addWidget(self.mitre_table)
        self.mitre_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.mitre_table)
    
    def create_timeline_tab(self):
        """Create the timeline tab"""
        layout = QVBoxLayout(self.timeline_tab)
        
        info_label = QLabel("File System Activity Timeline (MAC Times)")
        info_label.setStyleSheet("font-weight: bold; padding: 10px;")
        layout.addWidget(info_label)
        
        self.timeline_table = QTableWidget()
        self.timeline_table.setColumnCount(5)
        self.timeline_table.setHorizontalHeaderLabels(["Timestamp", "Type", "Path", "Size", "Deleted"])
        self.timeline_table.horizontalHeader().setStretchLastSection(True)
        self.timeline_table.setSortingEnabled(True)
        layout.addWidget(self.timeline_table)
    
    def create_threat_tab(self):
        """Create the Threat Classification tab"""
        main_layout = QVBoxLayout(self.threat_tab)
        main_layout.setContentsMargins(0, 0, 0, 0)
        
        # Create scroll area
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        
        scroll_widget = QWidget()
        layout = QVBoxLayout(scroll_widget)
        layout.setContentsMargins(10, 10, 10, 10)
        
        # Header
        header = QLabel("🎯 Threat Classification & Attack Analysis")
        header.setStyleSheet("font-weight: bold; font-size: 16px; padding: 10px; background-color: #2d2d44; color: white; border-radius: 5px;")
        layout.addWidget(header)
        
        desc = QLabel("Comprehensive threat analysis based on file characteristics, behaviors, and indicators of compromise (IOCs).")
        desc.setWordWrap(True)
        desc.setStyleSheet("padding: 10px; color: #888;")
        layout.addWidget(desc)
        
        # Threat Summary
        summary_group = QGroupBox("📊 Threat Summary")
        summary_layout = QGridLayout(summary_group)
        
        self.threat_critical_label = QLabel("0")
        self.threat_critical_label.setStyleSheet("font-size: 24px; font-weight: bold; color: #dc3545;")
        self.threat_high_label = QLabel("0")
        self.threat_high_label.setStyleSheet("font-size: 24px; font-weight: bold; color: #fd7e14;")
        self.threat_medium_label = QLabel("0")
        self.threat_medium_label.setStyleSheet("font-size: 24px; font-weight: bold; color: #ffc107;")
        self.threat_low_label = QLabel("0")
        self.threat_low_label.setStyleSheet("font-size: 24px; font-weight: bold; color: #28a745;")
        
        summary_layout.addWidget(QLabel("🔴 Critical:"), 0, 0)
        summary_layout.addWidget(self.threat_critical_label, 0, 1)
        summary_layout.addWidget(QLabel("🟠 High:"), 0, 2)
        summary_layout.addWidget(self.threat_high_label, 0, 3)
        summary_layout.addWidget(QLabel("🟡 Medium:"), 1, 0)
        summary_layout.addWidget(self.threat_medium_label, 1, 1)
        summary_layout.addWidget(QLabel("🟢 Low:"), 1, 2)
        summary_layout.addWidget(self.threat_low_label, 1, 3)
        
        layout.addWidget(summary_group)
        
        # Attack Categories
        attack_group = QGroupBox("⚔️ Attack Categories Detected")
        attack_layout = QVBoxLayout(attack_group)
        
        self.attack_categories_text = QTextEdit()
        self.attack_categories_text.setReadOnly(True)
        self.attack_categories_text.setMaximumHeight(200)
        self.attack_categories_text.setText("No analysis performed yet. Open a disk image to analyze.")
        attack_layout.addWidget(self.attack_categories_text)
        
        layout.addWidget(attack_group)
        
        # Detailed Threats Table
        threats_group = QGroupBox("📋 Detailed Threat Findings")
        threats_layout = QVBoxLayout(threats_group)
        
        self.threats_table = QTableWidget()
        self.threats_table.setColumnCount(6)
        self.threats_table.setHorizontalHeaderLabels([
            "Severity", "Category", "Description", "File Path", "Indicator", "Recommendation"
        ])
        self.threats_table.horizontalHeader().setStretchLastSection(True)
        self.threats_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.threats_table.setSortingEnabled(True)
        self.threats_table.setColumnWidth(0, 80)
        self.threats_table.setColumnWidth(1, 120)
        self.threats_table.setColumnWidth(2, 200)
        self.threats_table.setColumnWidth(3, 250)
        self.threats_table.setColumnWidth(4, 150)
        threats_layout.addWidget(self.threats_table)
        
        layout.addWidget(threats_group)
        
        # IOC Summary
        ioc_group = QGroupBox("🔍 Indicators of Compromise (IOCs)")
        ioc_layout = QVBoxLayout(ioc_group)
        
        self.ioc_text = QTextEdit()
        self.ioc_text.setReadOnly(True)
        self.ioc_text.setMaximumHeight(150)
        self.ioc_text.setText("IOCs will be extracted during analysis.")
        ioc_layout.addWidget(self.ioc_text)
        
        layout.addWidget(ioc_group)
        
        layout.addStretch()
        scroll.setWidget(scroll_widget)
        main_layout.addWidget(scroll)
    
    def create_hidden_tab(self):
        """Create the hidden/system files tab"""
        layout = QVBoxLayout(self.hidden_tab)
        
        info_label = QLabel("Hidden and System Files - Files with hidden or system attributes")
        info_label.setStyleSheet("font-weight: bold; padding: 10px;")
        layout.addWidget(info_label)
        
        # Add filter checkboxes
        filter_layout = QHBoxLayout()
        self.show_hidden_cb = QCheckBox("Show Hidden Files")
        self.show_hidden_cb.setChecked(True)
        self.show_hidden_cb.stateChanged.connect(self.filter_hidden_table)
        filter_layout.addWidget(self.show_hidden_cb)
        
        self.show_system_cb = QCheckBox("Show System Files")
        self.show_system_cb.setChecked(True)
        self.show_system_cb.stateChanged.connect(self.filter_hidden_table)
        filter_layout.addWidget(self.show_system_cb)
        
        filter_layout.addStretch()
        layout.addLayout(filter_layout)
        
        self.hidden_table = QTableWidget()
        self.hidden_table.setColumnCount(7)
        self.hidden_table.setHorizontalHeaderLabels(["Name", "Path", "Size", "Type", "Hidden", "System", "Modified"])
        self.hidden_table.horizontalHeader().setStretchLastSection(True)
        self.hidden_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.hidden_table.setSortingEnabled(True)
        self.hidden_table.itemSelectionChanged.connect(self.on_hidden_file_selected)
        layout.addWidget(self.hidden_table)
    
    def create_ads_tab(self):
        """Create the Alternate Data Streams tab"""
        layout = QVBoxLayout(self.ads_tab)
        
        info_label = QLabel("Alternate Data Streams (NTFS) - Hidden data streams attached to files")
        info_label.setStyleSheet("font-weight: bold; padding: 10px; color: #ff9800;")
        layout.addWidget(info_label)
        
        # Toolbar for ADS actions
        ads_toolbar = QHBoxLayout()
        self.extract_ads_btn = QPushButton("Extract Selected ADS")
        self.extract_ads_btn.clicked.connect(self.extract_selected_ads)
        ads_toolbar.addWidget(self.extract_ads_btn)
        ads_toolbar.addStretch()
        layout.addLayout(ads_toolbar)
        
        self.ads_table = QTableWidget()
        self.ads_table.setColumnCount(5)
        self.ads_table.setHorizontalHeaderLabels(["Parent File", "Stream Name", "Size", "Parent Inode", "Stream ID"])
        self.ads_table.horizontalHeader().setStretchLastSection(True)
        self.ads_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        layout.addWidget(self.ads_table)
    
    def create_file_details_panel(self):
        """Create the right-side file details panel (always visible)"""
        self.file_details_panel = QWidget()
        layout = QVBoxLayout(self.file_details_panel)
        layout.setContentsMargins(5, 5, 5, 5)
        
        # Header
        header_label = QLabel("📄 File Details & Preview")
        header_label.setStyleSheet("font-weight: bold; font-size: 14px; padding: 10px; background-color: #2d2d44; color: white; border-radius: 5px;")
        header_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(header_label)
        
        # Create scroll area for metadata
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        
        scroll_widget = QWidget()
        scroll_layout = QVBoxLayout(scroll_widget)
        
        # Metadata group
        metadata_group = QGroupBox("File Metadata")
        metadata_form = QFormLayout(metadata_group)
        metadata_form.setLabelAlignment(Qt.AlignRight)
        metadata_form.setFormAlignment(Qt.AlignLeft | Qt.AlignTop)
        
        self.meta_name_label = QLabel("--")
        self.meta_name_label.setWordWrap(True)
        self.meta_path_label = QLabel("--")
        self.meta_path_label.setWordWrap(True)
        self.meta_size_label = QLabel("--")
        self.meta_type_label = QLabel("--")
        self.meta_inode_label = QLabel("--")
        self.meta_created_label = QLabel("--")
        self.meta_modified_label = QLabel("--")
        self.meta_accessed_label = QLabel("--")
        self.meta_changed_label = QLabel("--")
        self.meta_uid_label = QLabel("--")
        self.meta_gid_label = QLabel("--")
        self.meta_mode_label = QLabel("--")
        self.meta_deleted_label = QLabel("--")
        self.meta_hidden_label = QLabel("--")
        self.meta_system_label = QLabel("--")
        self.meta_ads_label = QLabel("--")
        self.meta_ads_label.setWordWrap(True)
        
        metadata_form.addRow("Name:", self.meta_name_label)
        metadata_form.addRow("Path:", self.meta_path_label)
        metadata_form.addRow("Size:", self.meta_size_label)
        metadata_form.addRow("Type:", self.meta_type_label)
        metadata_form.addRow("Inode:", self.meta_inode_label)
        metadata_form.addRow("Created:", self.meta_created_label)
        metadata_form.addRow("Modified:", self.meta_modified_label)
        metadata_form.addRow("Accessed:", self.meta_accessed_label)
        metadata_form.addRow("Changed:", self.meta_changed_label)
        metadata_form.addRow("UID:", self.meta_uid_label)
        metadata_form.addRow("GID:", self.meta_gid_label)
        metadata_form.addRow("Mode:", self.meta_mode_label)
        metadata_form.addRow("Deleted:", self.meta_deleted_label)
        metadata_form.addRow("Hidden:", self.meta_hidden_label)
        metadata_form.addRow("System:", self.meta_system_label)
        metadata_form.addRow("ADS:", self.meta_ads_label)
        
        scroll_layout.addWidget(metadata_group)
        
        # Security Analysis group
        security_group = QGroupBox("🔒 Security Analysis")
        security_form = QFormLayout(security_group)
        security_form.setLabelAlignment(Qt.AlignRight)
        
        self.meta_magic_bytes_label = QLabel("--")
        self.meta_spoofed_label = QLabel("--")
        self.meta_spoofing_details_label = QLabel("--")
        self.meta_spoofing_details_label.setWordWrap(True)
        self.meta_tampered_label = QLabel("--")
        self.meta_tampering_details_label = QLabel("--")
        self.meta_tampering_details_label.setWordWrap(True)
        
        security_form.addRow("Magic Bytes:", self.meta_magic_bytes_label)
        security_form.addRow("Spoofed:", self.meta_spoofed_label)
        security_form.addRow("Details:", self.meta_spoofing_details_label)
        security_form.addRow("Tampered:", self.meta_tampered_label)
        security_form.addRow("Details:", self.meta_tampering_details_label)
        
        scroll_layout.addWidget(security_group)
        
        # Hash group
        hash_group = QGroupBox("File Hashes")
        hash_form = QFormLayout(hash_group)
        hash_form.setLabelAlignment(Qt.AlignRight)
        
        self.meta_md5_label = QLabel("Not calculated")
        self.meta_md5_label.setWordWrap(True)
        self.meta_sha256_label = QLabel("Not calculated")
        self.meta_sha256_label.setWordWrap(True)
        
        hash_form.addRow("MD5:", self.meta_md5_label)
        hash_form.addRow("SHA256:", self.meta_sha256_label)
        
        scroll_layout.addWidget(hash_group)
        
        # Action buttons
        actions_group = QGroupBox("🔧 Actions")
        actions_layout = QVBoxLayout(actions_group)
        
        self.calc_hash_btn = QPushButton("🔑 Calculate Hash")
        self.calc_hash_btn.clicked.connect(self.calculate_selected_file_hash)
        actions_layout.addWidget(self.calc_hash_btn)
        
        self.extract_file_btn = QPushButton("📥 Extract File")
        self.extract_file_btn.clicked.connect(self.extract_selected_file)
        actions_layout.addWidget(self.extract_file_btn)
        
        self.recover_file_btn = QPushButton("♻️ Recover Deleted")
        self.recover_file_btn.clicked.connect(self.recover_selected_file)
        actions_layout.addWidget(self.recover_file_btn)
        
        self.extract_strings_btn = QPushButton("📝 Extract Strings")
        self.extract_strings_btn.clicked.connect(self.extract_file_strings)
        actions_layout.addWidget(self.extract_strings_btn)
        
        self.copy_path_btn = QPushButton("📋 Copy Path")
        self.copy_path_btn.clicked.connect(self.copy_file_path)
        actions_layout.addWidget(self.copy_path_btn)
        
        scroll_layout.addWidget(actions_group)
        
        scroll_layout.addStretch()
        scroll.setWidget(scroll_widget)
        layout.addWidget(scroll, 2)
        
        # Preview section (collapsible)
        preview_group = QGroupBox("File Preview")
        preview_layout = QVBoxLayout(preview_group)
        
        # Preview mode selector
        preview_mode_layout = QHBoxLayout()
        self.preview_mode_group = QButtonGroup()
        self.hex_mode_btn = QRadioButton("Hex")
        self.text_mode_btn = QRadioButton("Text")
        self.image_mode_btn = QRadioButton("Image")
        self.hex_mode_btn.setChecked(True)
        
        self.preview_mode_group.addButton(self.hex_mode_btn, 0)
        self.preview_mode_group.addButton(self.text_mode_btn, 1)
        self.preview_mode_group.addButton(self.image_mode_btn, 2)
        
        self.preview_mode_group.buttonClicked.connect(self.update_preview_mode)
        
        preview_mode_layout.addWidget(self.hex_mode_btn)
        preview_mode_layout.addWidget(self.text_mode_btn)
        preview_mode_layout.addWidget(self.image_mode_btn)
        preview_mode_layout.addStretch()
        preview_layout.addLayout(preview_mode_layout)
        
        # Preview content area (stacked widget for different views)
        self.preview_stack = QTabWidget()
        self.preview_stack.setMaximumHeight(300)
        
        # Hex view
        self.hex_view = QTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(QFont("Courier New", 9))
        self.hex_view.setMaximumHeight(250)
        self.preview_stack.addTab(self.hex_view, "Hex")
        
        # Text view
        self.text_view = QTextEdit()
        self.text_view.setReadOnly(True)
        self.text_view.setMaximumHeight(250)
        self.preview_stack.addTab(self.text_view, "Text")
        
        # Image view
        self.image_view = QLabel()
        self.image_view.setAlignment(Qt.AlignCenter)
        self.image_view.setMaximumHeight(250)
        image_scroll = QScrollArea()
        image_scroll.setWidget(self.image_view)
        image_scroll.setWidgetResizable(True)
        self.preview_stack.addTab(image_scroll, "Image")
        
        preview_layout.addWidget(self.preview_stack)
        layout.addWidget(preview_group, 1)
        
        # Store currently selected file
        self.selected_file_entry = None
    
    def create_preview_tab(self):
        """Create the file preview/metadata tab - DEPRECATED, kept for compatibility"""
        # This method is now deprecated as we have the right-side panel
        # Kept for compatibility but not used
        pass
        
        # Metadata form
        metadata_group = QGroupBox("File Properties")
        metadata_form = QFormLayout(metadata_group)
        
        self.meta_name_label = QLabel("--")
        self.meta_path_label = QLabel("--")
        self.meta_size_label = QLabel("--")
        self.meta_type_label = QLabel("--")
        self.meta_inode_label = QLabel("--")
        self.meta_created_label = QLabel("--")
        self.meta_modified_label = QLabel("--")
        self.meta_accessed_label = QLabel("--")
        self.meta_changed_label = QLabel("--")
        self.meta_uid_label = QLabel("--")
        self.meta_gid_label = QLabel("--")
        self.meta_mode_label = QLabel("--")
        self.meta_deleted_label = QLabel("--")
        self.meta_hidden_label = QLabel("--")
        self.meta_system_label = QLabel("--")
        self.meta_ads_label = QLabel("--")
        self.meta_md5_label = QLabel("--")
        self.meta_sha256_label = QLabel("--")
        
        # Spoofing and Tampering labels
        self.meta_spoofed_label = QLabel("--")
        self.meta_spoofing_details_label = QLabel("--")
        self.meta_spoofing_details_label.setWordWrap(True)
        self.meta_tampered_label = QLabel("--")
        self.meta_tampering_details_label = QLabel("--")
        self.meta_tampering_details_label.setWordWrap(True)
        self.meta_magic_bytes_label = QLabel("--")
        
        metadata_form.addRow("Name:", self.meta_name_label)
        metadata_form.addRow("Path:", self.meta_path_label)
        metadata_form.addRow("Size:", self.meta_size_label)
        metadata_form.addRow("Type:", self.meta_type_label)
        metadata_form.addRow("Inode:", self.meta_inode_label)
        metadata_form.addRow("Created:", self.meta_created_label)
        metadata_form.addRow("Modified:", self.meta_modified_label)
        metadata_form.addRow("Accessed:", self.meta_accessed_label)
        metadata_form.addRow("Changed:", self.meta_changed_label)
        metadata_form.addRow("UID:", self.meta_uid_label)
        metadata_form.addRow("GID:", self.meta_gid_label)
        metadata_form.addRow("Mode:", self.meta_mode_label)
        metadata_form.addRow("Deleted:", self.meta_deleted_label)
        metadata_form.addRow("Hidden:", self.meta_hidden_label)
        metadata_form.addRow("System:", self.meta_system_label)
        metadata_form.addRow("Has ADS:", self.meta_ads_label)
        metadata_form.addRow("Magic Bytes:", self.meta_magic_bytes_label)
        metadata_form.addRow("Spoofed:", self.meta_spoofed_label)
        metadata_form.addRow("Spoofing Details:", self.meta_spoofing_details_label)
        metadata_form.addRow("Tampered:", self.meta_tampered_label)
        metadata_form.addRow("Tampering Details:", self.meta_tampering_details_label)
        metadata_form.addRow("MD5:", self.meta_md5_label)
        metadata_form.addRow("SHA256:", self.meta_sha256_label)
        
        metadata_layout.addWidget(metadata_group)
        
        # Action buttons
        action_layout = QHBoxLayout()
        self.calc_hash_btn = QPushButton("Calculate Hash")
        self.calc_hash_btn.clicked.connect(self.calculate_selected_file_hash)
        action_layout.addWidget(self.calc_hash_btn)
        
        self.extract_file_btn = QPushButton("Extract File")
        self.extract_file_btn.clicked.connect(self.extract_selected_file)
        action_layout.addWidget(self.extract_file_btn)
        
        self.recover_file_btn = QPushButton("Recover Deleted")
        self.recover_file_btn.clicked.connect(self.recover_selected_file)
        action_layout.addWidget(self.recover_file_btn)
        
        action_layout.addStretch()
        metadata_layout.addLayout(action_layout)
        
        preview_splitter.addWidget(metadata_widget)
        
        # Bottom: File Content Preview
        preview_widget = QWidget()
        preview_layout = QVBoxLayout(preview_widget)
        
        preview_label = QLabel("File Content Preview")
        preview_label.setStyleSheet("font-weight: bold; padding: 5px;")
        preview_layout.addWidget(preview_label)
        
        # Preview mode selector
        preview_mode_layout = QHBoxLayout()
        self.preview_mode_group = QButtonGroup()
        self.hex_mode_btn = QRadioButton("Hex View")
        self.text_mode_btn = QRadioButton("Text View")
        self.image_mode_btn = QRadioButton("Image View")
        self.hex_mode_btn.setChecked(True)
        
        self.preview_mode_group.addButton(self.hex_mode_btn, 0)
        self.preview_mode_group.addButton(self.text_mode_btn, 1)
        self.preview_mode_group.addButton(self.image_mode_btn, 2)
        
        self.preview_mode_group.buttonClicked.connect(self.update_preview_mode)
        
        preview_mode_layout.addWidget(self.hex_mode_btn)
        preview_mode_layout.addWidget(self.text_mode_btn)
        preview_mode_layout.addWidget(self.image_mode_btn)
        preview_mode_layout.addStretch()
        preview_layout.addLayout(preview_mode_layout)
        
        # Preview content area (stacked widget for different views)
        self.preview_stack = QTabWidget()
        
        # Hex view
        self.hex_view = QTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setFont(QFont("Courier New", 10))
        self.preview_stack.addTab(self.hex_view, "Hex")
        
        # Text view
        self.text_view = QTextEdit()
        self.text_view.setReadOnly(True)
        self.preview_stack.addTab(self.text_view, "Text")
        
        # Image view
        self.image_view = QLabel()
        self.image_view.setAlignment(Qt.AlignCenter)
        self.image_view.setMinimumHeight(200)
        image_scroll = QScrollArea()
        image_scroll.setWidget(self.image_view)
        image_scroll.setWidgetResizable(True)
        self.preview_stack.addTab(image_scroll, "Image")
        
        preview_layout.addWidget(self.preview_stack)
        
        preview_splitter.addWidget(preview_widget)
        preview_splitter.setSizes([300, 400])
        
        layout.addWidget(preview_splitter)
        
        # Store currently selected file
        self.selected_file_entry = None
    
    def apply_theme(self):
        """Apply dark or light theme"""
        if self.dark_mode:
            self.setStyleSheet("""
                QMainWindow, QWidget { background-color: #1e1e2e; color: #cdd6f4; }
                QMenuBar { background-color: #181825; color: #cdd6f4; }
                QMenuBar::item:selected { background-color: #313244; }
                QMenu { background-color: #1e1e2e; color: #cdd6f4; border: 1px solid #313244; }
                QMenu::item:selected { background-color: #313244; }
                QToolBar { background-color: #181825; border: none; spacing: 5px; padding: 5px; }
                QPushButton { background-color: #313244; color: #cdd6f4; border: none; padding: 8px 16px; border-radius: 5px; }
                QPushButton:hover { background-color: #45475a; }
                QLineEdit, QTextEdit { background-color: #313244; color: #cdd6f4; border: 1px solid #45475a; border-radius: 5px; padding: 5px; }
                QTableWidget { background-color: #1e1e2e; color: #cdd6f4; gridline-color: #313244; }
                QTableWidget::item { padding: 5px; }
                QTableWidget::item:selected { background-color: #313244; }
                QHeaderView::section { background-color: #181825; color: #cdd6f4; padding: 8px; border: none; }
                QTreeWidget { background-color: #1e1e2e; color: #cdd6f4; }
                QTreeWidget::item:selected { background-color: #313244; }
                QGroupBox { border: 1px solid #313244; border-radius: 5px; margin-top: 10px; padding-top: 10px; }
                QGroupBox::title { color: #89b4fa; }
                QTabWidget::pane { border: 1px solid #313244; }
                QTabBar::tab { background-color: #181825; color: #cdd6f4; padding: 10px 20px; }
                QTabBar::tab:selected { background-color: #313244; }
                QStatusBar { background-color: #181825; color: #cdd6f4; }
                QProgressBar { background-color: #313244; border-radius: 5px; text-align: center; }
                QProgressBar::chunk { background-color: #89b4fa; border-radius: 5px; }
                QLabel { color: #cdd6f4; }
                QScrollBar:vertical { background-color: #1e1e2e; width: 12px; }
                QScrollBar::handle:vertical { background-color: #45475a; border-radius: 6px; }
            """)
        else:
            self.setStyleSheet("""
                QMainWindow, QWidget { background-color: #f8f9fa; color: #212529; }
                QMenuBar { background-color: #ffffff; color: #212529; }
                QMenuBar::item:selected { background-color: #e9ecef; }
                QMenu { background-color: #ffffff; color: #212529; border: 1px solid #dee2e6; }
                QMenu::item:selected { background-color: #e9ecef; }
                QToolBar { background-color: #ffffff; border-bottom: 1px solid #dee2e6; spacing: 5px; padding: 5px; }
                QPushButton { background-color: #0d6efd; color: white; border: none; padding: 8px 16px; border-radius: 5px; }
                QPushButton:hover { background-color: #0b5ed7; }
                QLineEdit, QTextEdit { background-color: #ffffff; color: #212529; border: 1px solid #ced4da; border-radius: 5px; padding: 5px; }
                QTableWidget { background-color: #ffffff; color: #212529; gridline-color: #dee2e6; }
                QTableWidget::item:selected { background-color: #e7f1ff; }
                QHeaderView::section { background-color: #e9ecef; color: #212529; padding: 8px; border: none; }
                QTreeWidget { background-color: #ffffff; color: #212529; }
                QTreeWidget::item:selected { background-color: #e7f1ff; }
                QGroupBox { border: 1px solid #dee2e6; border-radius: 5px; margin-top: 10px; padding-top: 10px; }
                QGroupBox::title { color: #0d6efd; }
                QTabWidget::pane { border: 1px solid #dee2e6; }
                QTabBar::tab { background-color: #e9ecef; color: #212529; padding: 10px 20px; }
                QTabBar::tab:selected { background-color: #ffffff; }
                QStatusBar { background-color: #ffffff; color: #212529; border-top: 1px solid #dee2e6; }
                QProgressBar { background-color: #e9ecef; border-radius: 5px; text-align: center; }
                QProgressBar::chunk { background-color: #0d6efd; border-radius: 5px; }
            """)
    
    def toggle_theme(self):
        """Toggle between dark and light theme"""
        self.dark_mode = not self.dark_mode
        self.apply_theme()
    
    def open_image(self):
        """Open a disk image file"""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open Disk Image",
            "", "Disk Images (*.e01 *.E01 *.raw *.dd *.img);;All Files (*)"
        )
        
        if not file_path:
            return
        
        # Get case information
        case_id, ok = QInputDialog.getText(self, "Case Information", "Enter Case ID:")
        if not ok:
            case_id = f"CASE-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
        
        case_name, ok = QInputDialog.getText(self, "Case Information", "Enter Case Name:")
        if not ok:
            case_name = "Forensic Analysis"
        
        examiner, ok = QInputDialog.getText(self, "Case Information", "Enter Examiner Name:")
        if not ok:
            examiner = "Unknown"
        
        case_info = {
            'case_id': case_id,
            'case_name': case_name,
            'examiner': examiner
        }
        
        # Start analysis
        self.start_analysis(file_path, case_info)
    
    def start_analysis(self, image_path: str, case_info: dict):
        """Start background analysis with detailed progress"""
        self.progress_bar.show()
        self.progress_bar.setValue(0)
        self.status_bar.showMessage("Starting analysis...")
        
        # Show progress panel
        self.progress_detail_text.setText("🚀 Starting analysis...\n")
        
        self.worker = AnalysisWorker(image_path, case_info)
        self.worker.progress.connect(self.on_analysis_progress)
        self.worker.detailed_progress.connect(self.on_detailed_progress)
        self.worker.finished.connect(self.on_analysis_complete)
        self.worker.error.connect(self.on_analysis_error)
        self.worker.start()
    
    def on_analysis_progress(self, percent: int, message: str):
        """Handle analysis progress updates"""
        self.progress_bar.setValue(percent)
        self.progress_bar.setFormat(f"{percent}% - {message[:40]}...")
        self.status_bar.showMessage(message)
    
    def on_detailed_progress(self, message: str):
        """Handle detailed progress updates"""
        self.progress_detail_text.setText(message)
    
    def on_analysis_complete(self, case: ForensicCase):
        """Handle analysis completion"""
        self.case = case
        self.progress_bar.hide()
        self.status_bar.showMessage(f"Analysis complete: {len(case.files)} files found")
        
        # Update UI
        self.update_overview()
        self.update_files_table()
        self.update_deleted_table()
        self.update_hidden_table()
        self.update_ads_table()
        self.update_cia_display()
        self.update_mitre_table()
        self.update_threat_display()
        self.update_timeline()
        self.update_nav_tree()
        
        # Update progress panel with final summary
        spoofed_count = len([f for f in case.files if f.is_spoofed])
        tampered_count = len([f for f in case.files if f.is_tampered])
        self.progress_detail_text.setText(
            f"✅ ANALYSIS COMPLETE\n"
            f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
            f"📁 Files: {len(case.files)}\n"
            f"🗑️ Deleted: {len(case.deleted_files)}\n"
            f"👁️ Hidden: {len(case.hidden_files)}\n"
            f"⚠️ Spoofed: {spoofed_count}\n"
            f"🔴 Tampered: {tampered_count}\n"
            f"💾 ADS: {len(case.ads_entries)}\n"
            f"🛡️ Risk: {case.cia_assessment.risk_level.upper() if case.cia_assessment else 'N/A'}"
        )
        
        QMessageBox.information(self, "Analysis Complete", 
            f"Analysis completed successfully!\n\n"
            f"Files: {len(case.files)}\n"
            f"Deleted: {len(case.deleted_files)}\n"
            f"Hidden: {len(case.hidden_files)}\n"
            f"System: {len(case.system_files)}\n"
            f"ADS Entries: {len(case.ads_entries)}\n"
            f"MITRE Mappings: {len(case.mitre_mappings)}\n"
            f"CIA Score: {case.cia_assessment.overall_score:.1f}/100" if case.cia_assessment else "")
    
    def on_analysis_error(self, error_msg: str):
        """Handle analysis error"""
        self.progress_bar.hide()
        self.status_bar.showMessage("Analysis failed")
        QMessageBox.critical(self, "Analysis Error", f"Failed to analyze image:\n{error_msg}")
    
    def update_overview(self):
        """Update overview tab with case data"""
        if not self.case:
            return
        
        c = self.case
        self.case_id_label.setText(c.case_id)
        self.case_name_label.setText(c.case_name)
        self.examiner_label.setText(c.examiner)
        self.image_path_label.setText(c.image_path)
        self.image_size_label.setText(self._human_size(c.image_size))
        self.image_type_label.setText(c.image_type)
        self.md5_label.setText(c.image_hash_md5 or "Not calculated")
        self.sha256_label.setText(c.image_hash_sha256 or "Not calculated")
        
        total_files = len([f for f in c.files if f.file_type != 'directory'])
        total_dirs = len([f for f in c.files if f.file_type == 'directory'])
        
        self.total_files_label.setText(str(total_files))
        self.total_dirs_label.setText(str(total_dirs))
        self.deleted_files_label.setText(str(len(c.deleted_files)))
        self.total_size_label.setText(self._human_size(sum(f.size for f in c.files)))
        
        # Security findings (new)
        self.hidden_count_label.setText(str(len(c.hidden_files)))
        self.system_count_label.setText(str(len(c.system_files)))
        spoofed_count = len([f for f in c.files if f.is_spoofed])
        tampered_count = len([f for f in c.files if f.is_tampered])
        self.spoofed_count_label.setText(str(spoofed_count))
        self.tampered_count_label.setText(str(tampered_count))
        self.ads_count_label.setText(str(len(c.ads_entries)))
        self.mitre_count_overview_label.setText(str(len(c.mitre_mappings)))
        
        # CIA quick summary
        if c.cia_assessment:
            cia = c.cia_assessment
            self.overview_cia_c.setText(f"C: {cia.confidentiality_score:.0f}")
            self.overview_cia_i.setText(f"I: {cia.integrity_score:.0f}")
            self.overview_cia_a.setText(f"A: {cia.availability_score:.0f}")
            
            risk_colors = {'low': '#28a745', 'medium': '#ffc107', 'high': '#fd7e14', 'critical': '#dc3545'}
            color = risk_colors.get(cia.risk_level, '#6c757d')
            self.overview_risk.setText(f"Risk: {cia.risk_level.upper()}")
            self.overview_risk.setStyleSheet(f"font-size: 16px; font-weight: bold; padding: 10px; color: {color};")
        
        # Partitions table
        self.partitions_table.setRowCount(len(c.partitions))
        for i, p in enumerate(c.partitions):
            self.partitions_table.setItem(i, 0, QTableWidgetItem(str(p.index)))
            self.partitions_table.setItem(i, 1, QTableWidgetItem(p.description))
            self.partitions_table.setItem(i, 2, QTableWidgetItem(p.file_system or "Unknown"))
            self.partitions_table.setItem(i, 3, QTableWidgetItem(p.size_human))
    
    def update_files_table(self):
        """Update files table"""
        if not self.case:
            return
        
        files = [f for f in self.case.files if f.file_type != 'directory'][:5000]
        self.files_table.setRowCount(len(files))
        
        for i, f in enumerate(files):
            self.files_table.setItem(i, 0, QTableWidgetItem(f.name))
            self.files_table.setItem(i, 1, QTableWidgetItem(f.path))
            self.files_table.setItem(i, 2, QTableWidgetItem(self._human_size(f.size)))
            self.files_table.setItem(i, 3, QTableWidgetItem(f.file_type))
            self.files_table.setItem(i, 4, QTableWidgetItem(f.created_time.strftime('%Y-%m-%d %H:%M') if f.created_time else ''))
            self.files_table.setItem(i, 5, QTableWidgetItem(f.modified_time.strftime('%Y-%m-%d %H:%M') if f.modified_time else ''))
            self.files_table.setItem(i, 6, QTableWidgetItem(f.category))
            
            # Deleted column
            deleted_item = QTableWidgetItem("🗑️ YES" if f.deleted else "No")
            if f.deleted:
                deleted_item.setForeground(QColor("#dc3545"))
            self.files_table.setItem(i, 7, deleted_item)
            
            # ADS column - show if file has alternate data streams
            ads_item = QTableWidgetItem(f"💾 {len(f.ads_streams)}" if f.has_ads else "No")
            if f.has_ads:
                ads_item.setForeground(QColor("#ff9800"))
            self.files_table.setItem(i, 8, ads_item)
            
            # Spoofed column
            spoofed_item = QTableWidgetItem("⚠️ YES" if f.is_spoofed else "No")
            if f.is_spoofed:
                spoofed_item.setForeground(QColor("#ff9800"))
            self.files_table.setItem(i, 9, spoofed_item)
            
            # Tampered column
            tampered_item = QTableWidgetItem("⚠️ YES" if f.is_tampered else "No")
            if f.is_tampered:
                tampered_item.setForeground(QColor("#dc3545"))
            self.files_table.setItem(i, 10, tampered_item)
            
            # Inode column
            self.files_table.setItem(i, 11, QTableWidgetItem(str(f.inode)))
    
    def update_deleted_table(self):
        """Update deleted files table"""
        if not self.case:
            return
        
        self.deleted_table.setRowCount(len(self.case.deleted_files))
        
        for i, f in enumerate(self.case.deleted_files):
            self.deleted_table.setItem(i, 0, QTableWidgetItem(f.name))
            self.deleted_table.setItem(i, 1, QTableWidgetItem(f.path))
            self.deleted_table.setItem(i, 2, QTableWidgetItem(self._human_size(f.size)))
            self.deleted_table.setItem(i, 3, QTableWidgetItem(f.file_type))
            self.deleted_table.setItem(i, 4, QTableWidgetItem(f.modified_time.strftime('%Y-%m-%d %H:%M') if f.modified_time else ''))
            self.deleted_table.setItem(i, 5, QTableWidgetItem("Yes" if f.recoverable else "No"))
    
    def update_cia_display(self):
        """Update CIA assessment display"""
        if not self.case or not self.case.cia_assessment:
            return
        
        cia = self.case.cia_assessment
        self.c_score_label.setText(f"{cia.confidentiality_score:.0f}")
        self.i_score_label.setText(f"{cia.integrity_score:.0f}")
        self.a_score_label.setText(f"{cia.availability_score:.0f}")
        self.overall_score_label.setText(f"{cia.overall_score:.1f}")
        
        risk_colors = {'low': '#28a745', 'medium': '#ffc107', 'high': '#fd7e14', 'critical': '#dc3545'}
        color = risk_colors.get(cia.risk_level, '#6c757d')
        self.risk_label.setText(cia.risk_level.upper())
        self.risk_label.setStyleSheet(f"font-size: 24px; font-weight: bold; padding: 10px 20px; border-radius: 10px; background-color: {color}; color: white;")
        
        findings = "=== Confidentiality Findings ===\n"
        findings += "\n".join(cia.confidentiality_findings[:10]) or "None"
        findings += "\n\n=== Integrity Findings ===\n"
        findings += "\n".join(cia.integrity_findings[:10]) or "None"
        findings += "\n\n=== Availability Findings ===\n"
        findings += "\n".join(cia.availability_findings[:10]) or "None"
        findings += "\n\n=== Recommendations ===\n"
        findings += "\n".join(cia.recommendations) or "None"
        
        self.findings_text.setText(findings)
    
    def update_mitre_table(self):
        """Update MITRE ATT&CK table"""
        if not self.case:
            return
        
        mappings = self.case.mitre_mappings
        self.mitre_table.setRowCount(len(mappings))
        
        # Calculate statistics
        unique_techniques = set()
        unique_tactics = set()
        
        for i, m in enumerate(mappings):
            # Add items to table
            technique_id_item = QTableWidgetItem(m.get('technique_id', ''))
            technique_name_item = QTableWidgetItem(m.get('technique_name', ''))
            tactic_item = QTableWidgetItem(m.get('tactic', ''))
            evidence_item = QTableWidgetItem(m.get('evidence', '')[:80])
            
            # Format detected_at timestamp
            detected_at = m.get('detected_at', '')
            if detected_at:
                try:
                    dt = datetime.datetime.fromisoformat(detected_at)
                    detected_at_formatted = dt.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    detected_at_formatted = detected_at
            else:
                detected_at_formatted = ''
            detected_at_item = QTableWidgetItem(detected_at_formatted)
            
            # Color code by tactic
            tactic_name = m.get('tactic', '')
            if 'Defense Evasion' in tactic_name:
                color = QColor("#ff9800")
            elif 'Execution' in tactic_name:
                color = QColor("#dc3545")
            elif 'Credential Access' in tactic_name:
                color = QColor("#ffc107")
            elif 'Discovery' in tactic_name:
                color = QColor("#17a2b8")
            else:
                color = QColor("#6c757d")
            
            technique_id_item.setForeground(color)
            
            self.mitre_table.setItem(i, 0, technique_id_item)
            self.mitre_table.setItem(i, 1, technique_name_item)
            self.mitre_table.setItem(i, 2, tactic_item)
            self.mitre_table.setItem(i, 3, evidence_item)
            self.mitre_table.setItem(i, 4, detected_at_item)
            
            # Collect unique values for statistics
            unique_techniques.add(m.get('technique_id', ''))
            unique_tactics.add(m.get('tactic', ''))
        
        # Update statistics labels
        self.mitre_count_label.setText(f"Total Mappings: {len(mappings)}")
        self.mitre_tactics_label.setText(f"Unique Tactics: {len(unique_tactics)}")
        self.mitre_techniques_label.setText(f"Unique Techniques: {len(unique_techniques)}")
    
    def update_timeline(self):
        """Update timeline table"""
        if not self.case or not self.worker:
            return
        
        if hasattr(self.worker, 'analyzer') and self.worker.analyzer:
            timeline = self.worker.analyzer.generate_timeline()[:1000]
            self.timeline_table.setRowCount(len(timeline))
            
            for i, event in enumerate(timeline):
                self.timeline_table.setItem(i, 0, QTableWidgetItem(event['timestamp']))
                self.timeline_table.setItem(i, 1, QTableWidgetItem(event['type']))
                self.timeline_table.setItem(i, 2, QTableWidgetItem(event['path']))
                self.timeline_table.setItem(i, 3, QTableWidgetItem(str(event['size'])))
                self.timeline_table.setItem(i, 4, QTableWidgetItem("Yes" if event['deleted'] else "No"))
    
    def update_threat_display(self):
        """Update Threat Classification display"""
        if not self.case:
            return
        
        # Classify threats based on findings
        threats = []
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        
        attack_categories = {
            'Defense Evasion': [],
            'Execution': [],
            'Credential Access': [],
            'Persistence': [],
            'Discovery': [],
            'Data Exfiltration': [],
            'Anti-Forensics': []
        }
        
        # Analyze spoofed files - HIGH severity (potential malware evasion)
        for f in self.case.files:
            if f.is_spoofed:
                severity = "HIGH"
                high_count += 1
                threats.append({
                    'severity': severity,
                    'category': 'Defense Evasion',
                    'description': 'File type masquerading detected',
                    'file_path': f.path,
                    'indicator': ', '.join(f.spoofing_indicators[:2]),
                    'recommendation': 'Investigate file content and origin'
                })
                attack_categories['Defense Evasion'].append(f.path)
        
        # Analyze tampered files - MEDIUM to HIGH severity
        for f in self.case.files:
            if f.is_tampered:
                # Check for timestomping (more serious)
                if any('timestomp' in ind.lower() or 'identical' in ind.lower() for ind in f.tampering_indicators):
                    severity = "HIGH"
                    high_count += 1
                    attack_categories['Anti-Forensics'].append(f.path)
                else:
                    severity = "MEDIUM"
                    medium_count += 1
                
                threats.append({
                    'severity': severity,
                    'category': 'Anti-Forensics',
                    'description': 'Timestamp manipulation detected',
                    'file_path': f.path,
                    'indicator': ', '.join(f.tampering_indicators[:2]),
                    'recommendation': 'Examine file metadata and creation history'
                })
        
        # Analyze deleted files - varies by type
        for f in self.case.deleted_files:
            path_lower = f.path.lower()
            
            # Critical system files deleted
            if any(sys in path_lower for sys in ['ntuser.dat', 'sam', 'security', 'software', 'system']):
                severity = "CRITICAL"
                critical_count += 1
                threats.append({
                    'severity': severity,
                    'category': 'Anti-Forensics',
                    'description': 'Critical system/registry file deleted',
                    'file_path': f.path,
                    'indicator': 'System file deletion',
                    'recommendation': 'Attempt recovery - may contain evidence'
                })
                attack_categories['Anti-Forensics'].append(f.path)
            
            # Executable files deleted (potential malware cleanup)
            elif f.category == 'executables':
                severity = "HIGH"
                high_count += 1
                threats.append({
                    'severity': severity,
                    'category': 'Execution',
                    'description': 'Deleted executable found',
                    'file_path': f.path,
                    'indicator': 'Deleted program file',
                    'recommendation': 'Recover and analyze for malware'
                })
                attack_categories['Execution'].append(f.path)
        
        # Analyze files with ADS - MEDIUM severity
        for f in self.case.files:
            if f.has_ads:
                severity = "MEDIUM"
                medium_count += 1
                threats.append({
                    'severity': severity,
                    'category': 'Defense Evasion',
                    'description': 'Alternate Data Stream detected',
                    'file_path': f.path,
                    'indicator': f'{len(f.ads_streams)} hidden data streams',
                    'recommendation': 'Extract and analyze ADS content'
                })
                attack_categories['Defense Evasion'].append(f.path)
        
        # Check for credential files
        cred_patterns = ['password', 'credential', 'secret', 'private', 'key', '.pem', '.pfx', '.p12']
        for f in self.case.files:
            if any(pat in f.name.lower() for pat in cred_patterns):
                severity = "HIGH"
                high_count += 1
                threats.append({
                    'severity': severity,
                    'category': 'Credential Access',
                    'description': 'Potential credential file found',
                    'file_path': f.path,
                    'indicator': 'Credential-related filename',
                    'recommendation': 'Review file for sensitive data exposure'
                })
                attack_categories['Credential Access'].append(f.path)
        
        # Update summary labels
        self.threat_critical_label.setText(str(critical_count))
        self.threat_high_label.setText(str(high_count))
        self.threat_medium_label.setText(str(medium_count))
        self.threat_low_label.setText(str(low_count))
        
        # Update attack categories text
        categories_text = "🎯 ATTACK CATEGORIES DETECTED\n"
        categories_text += "━" * 40 + "\n\n"
        
        for cat, files in attack_categories.items():
            if files:
                categories_text += f"⚠️ {cat}: {len(files)} findings\n"
        
        if not any(attack_categories.values()):
            categories_text += "✅ No significant attack indicators detected.\n"
        
        self.attack_categories_text.setText(categories_text)
        
        # Update threats table
        self.threats_table.setRowCount(len(threats[:500]))  # Limit to 500
        
        severity_colors = {
            'CRITICAL': '#dc3545',
            'HIGH': '#fd7e14',
            'MEDIUM': '#ffc107',
            'LOW': '#28a745'
        }
        
        for i, t in enumerate(threats[:500]):
            severity_item = QTableWidgetItem(t['severity'])
            severity_item.setForeground(QColor(severity_colors.get(t['severity'], '#6c757d')))
            
            self.threats_table.setItem(i, 0, severity_item)
            self.threats_table.setItem(i, 1, QTableWidgetItem(t['category']))
            self.threats_table.setItem(i, 2, QTableWidgetItem(t['description']))
            self.threats_table.setItem(i, 3, QTableWidgetItem(t['file_path'][:60]))
            self.threats_table.setItem(i, 4, QTableWidgetItem(t['indicator'][:40]))
            self.threats_table.setItem(i, 5, QTableWidgetItem(t['recommendation'][:50]))
        
        # Update IOC summary
        ioc_text = "🔍 INDICATORS OF COMPROMISE (IOCs)\n"
        ioc_text += "━" * 40 + "\n\n"
        
        # Collect file hashes of suspicious files
        ioc_text += "📁 Suspicious File Hashes:\n"
        suspicious_files = [f for f in self.case.files if f.is_spoofed or f.is_tampered][:10]
        for f in suspicious_files:
            if f.md5:
                ioc_text += f"  MD5: {f.md5} ({f.name})\n"
        
        if not suspicious_files:
            ioc_text += "  No suspicious file hashes collected yet.\n"
        
        ioc_text += "\n🌐 Potential IOC Paths:\n"
        for path in list(attack_categories['Defense Evasion'])[:5]:
            ioc_text += f"  • {path[:60]}\n"
        
        self.ioc_text.setText(ioc_text)
    
    def update_hidden_table(self):
        """Update hidden/system files table"""
        if not self.case:
            return
        
        # Combine hidden and system files (some may be both)
        all_special = []
        seen_paths = set()
        
        for f in self.case.hidden_files:
            if f.path not in seen_paths:
                all_special.append(f)
                seen_paths.add(f.path)
        
        for f in self.case.system_files:
            if f.path not in seen_paths:
                all_special.append(f)
                seen_paths.add(f.path)
        
        self.hidden_table.setRowCount(len(all_special))
        
        for i, f in enumerate(all_special):
            self.hidden_table.setItem(i, 0, QTableWidgetItem(f.name))
            self.hidden_table.setItem(i, 1, QTableWidgetItem(f.path))
            self.hidden_table.setItem(i, 2, QTableWidgetItem(self._human_size(f.size)))
            self.hidden_table.setItem(i, 3, QTableWidgetItem(f.file_type))
            self.hidden_table.setItem(i, 4, QTableWidgetItem("Yes" if f.is_hidden else "No"))
            self.hidden_table.setItem(i, 5, QTableWidgetItem("Yes" if f.is_system else "No"))
            self.hidden_table.setItem(i, 6, QTableWidgetItem(f.modified_time.strftime('%Y-%m-%d %H:%M') if f.modified_time else ''))
    
    def update_ads_table(self):
        """Update Alternate Data Streams table"""
        if not self.case:
            return
        
        ads_list = self.case.ads_entries
        self.ads_table.setRowCount(len(ads_list))
        
        for i, ads in enumerate(ads_list):
            self.ads_table.setItem(i, 0, QTableWidgetItem(ads.parent_path))
            self.ads_table.setItem(i, 1, QTableWidgetItem(ads.stream_name))
            self.ads_table.setItem(i, 2, QTableWidgetItem(ads.size_human))
            self.ads_table.setItem(i, 3, QTableWidgetItem(str(ads.parent_inode)))
            self.ads_table.setItem(i, 4, QTableWidgetItem(str(ads.inode)))
    
    def filter_hidden_table(self):
        """Filter hidden/system files table based on checkboxes"""
        if not self.case:
            return
        
        show_hidden = self.show_hidden_cb.isChecked()
        show_system = self.show_system_cb.isChecked()
        
        for i in range(self.hidden_table.rowCount()):
            is_hidden = self.hidden_table.item(i, 4).text() == "Yes"
            is_system = self.hidden_table.item(i, 5).text() == "Yes"
            
            show = (show_hidden and is_hidden) or (show_system and is_system)
            self.hidden_table.setRowHidden(i, not show)
    
    def on_hidden_file_selected(self):
        """Handle hidden file table selection"""
        selected = self.hidden_table.selectedItems()
        if selected:
            row = selected[0].row()
            path = self.hidden_table.item(row, 1).text()
            # Find the file entry
            for f in self.case.files:
                if f.path == path:
                    self.show_file_metadata(f)
                    break
    
    def show_file_metadata(self, file_entry: FileEntry):
        """Display file metadata in the preview tab"""
        self.selected_file_entry = file_entry
        
        self.meta_name_label.setText(file_entry.name)
        self.meta_path_label.setText(file_entry.path)
        self.meta_size_label.setText(f"{file_entry.size} bytes ({file_entry.size_human})")
        self.meta_type_label.setText(f"{file_entry.file_type} ({file_entry.category})")
        self.meta_inode_label.setText(str(file_entry.inode))
        self.meta_created_label.setText(file_entry.created_time.strftime('%Y-%m-%d %H:%M:%S UTC') if file_entry.created_time else '--')
        self.meta_modified_label.setText(file_entry.modified_time.strftime('%Y-%m-%d %H:%M:%S UTC') if file_entry.modified_time else '--')
        self.meta_accessed_label.setText(file_entry.accessed_time.strftime('%Y-%m-%d %H:%M:%S UTC') if file_entry.accessed_time else '--')
        self.meta_changed_label.setText(file_entry.changed_time.strftime('%Y-%m-%d %H:%M:%S UTC') if file_entry.changed_time else '--')
        self.meta_uid_label.setText(str(file_entry.uid) if file_entry.uid is not None else '--')
        self.meta_gid_label.setText(str(file_entry.gid) if file_entry.gid is not None else '--')
        self.meta_mode_label.setText(file_entry.mode or '--')
        self.meta_deleted_label.setText("Yes" if file_entry.deleted else "No")
        self.meta_deleted_label.setStyleSheet("color: red; font-weight: bold;" if file_entry.deleted else "")
        self.meta_hidden_label.setText("Yes" if file_entry.is_hidden else "No")
        self.meta_system_label.setText("Yes" if file_entry.is_system else "No")
        # Show ADS details with stream names
        if file_entry.has_ads and file_entry.ads_streams:
            ads_info = f"Yes ({len(file_entry.ads_streams)} streams)\n"
            for ads in file_entry.ads_streams[:5]:  # Show first 5 ADS
                ads_info += f"  :{ads.get('name', 'unknown')} ({ads.get('size_human', 'N/A')})\n"
            if len(file_entry.ads_streams) > 5:
                ads_info += f"  ... and {len(file_entry.ads_streams) - 5} more"
            self.meta_ads_label.setText(ads_info.strip())
            self.meta_ads_label.setStyleSheet("color: #ff9800; font-weight: bold;")
        else:
            self.meta_ads_label.setText("No")
            self.meta_ads_label.setStyleSheet("")
        
        # Display magic bytes
        self.meta_magic_bytes_label.setText(file_entry.magic_bytes or "Not available")
        
        # Display spoofing information
        if file_entry.is_spoofed:
            self.meta_spoofed_label.setText("YES ⚠️")
            self.meta_spoofed_label.setStyleSheet("color: #ff9800; font-weight: bold;")
            self.meta_spoofing_details_label.setText("\n".join(file_entry.spoofing_indicators))
            self.meta_spoofing_details_label.setStyleSheet("color: #ff9800; font-size: 10px;")
        else:
            self.meta_spoofed_label.setText("No")
            self.meta_spoofed_label.setStyleSheet("")
            self.meta_spoofing_details_label.setText("No spoofing detected")
            self.meta_spoofing_details_label.setStyleSheet("color: #28a745; font-size: 10px;")
        
        # Display tampering information
        if file_entry.is_tampered:
            self.meta_tampered_label.setText("YES ⚠️")
            self.meta_tampered_label.setStyleSheet("color: #dc3545; font-weight: bold;")
            self.meta_tampering_details_label.setText("\n".join(file_entry.tampering_indicators))
            self.meta_tampering_details_label.setStyleSheet("color: #dc3545; font-size: 10px;")
        else:
            self.meta_tampered_label.setText("No")
            self.meta_tampered_label.setStyleSheet("")
            self.meta_tampering_details_label.setText("No tampering detected")
            self.meta_tampering_details_label.setStyleSheet("color: #28a745; font-size: 10px;")
        
        self.meta_md5_label.setText(file_entry.md5 or "Not calculated")
        self.meta_sha256_label.setText(file_entry.sha256 or "Not calculated")
        
        # Update preview if this is a file
        if file_entry.file_type == 'file':
            self.update_file_preview(file_entry)
    
    def update_file_preview(self, file_entry: FileEntry):
        """Update file preview content"""
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            return
        
        try:
            content = self.worker.analyzer.get_file_content(file_entry, max_bytes=65536)
            
            # Hex view
            hex_lines = []
            for i in range(0, min(len(content), 4096), 16):
                chunk = content[i:i+16]
                hex_part = ' '.join(f'{b:02X}' for b in chunk)
                ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                hex_lines.append(f"{i:08X}  {hex_part:<48}  {ascii_part}")
            self.hex_view.setText('\n'.join(hex_lines))
            
            # Text view
            try:
                text_content = content.decode('utf-8', errors='replace')[:8192]
                self.text_view.setText(text_content)
            except Exception:
                self.text_view.setText("[Unable to decode as text]")
            
            # Image view
            if file_entry.extension.lower() in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.ico']:
                try:
                    image = QImage()
                    if image.loadFromData(content):
                        pixmap = QPixmap.fromImage(image)
                        scaled = pixmap.scaled(400, 400, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                        self.image_view.setPixmap(scaled)
                    else:
                        self.image_view.setText("[Unable to load image]")
                except Exception:
                    self.image_view.setText("[Image load error]")
            else:
                self.image_view.setText("[Not an image file]")
                
        except Exception as e:
            self.hex_view.setText(f"[Error reading file: {e}]")
            self.text_view.setText(f"[Error reading file: {e}]")
            self.image_view.setText(f"[Error: {e}]")
    
    def update_preview_mode(self, button):
        """Handle preview mode radio button change"""
        if button == self.hex_mode_btn:
            self.preview_stack.setCurrentIndex(0)
        elif button == self.text_mode_btn:
            self.preview_stack.setCurrentIndex(1)
        elif button == self.image_mode_btn:
            self.preview_stack.setCurrentIndex(2)
    
    def calculate_selected_file_hash(self):
        """Calculate hash for the selected file"""
        if not self.selected_file_entry:
            QMessageBox.warning(self, "No Selection", "Please select a file first.")
            return
        
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            QMessageBox.warning(self, "No Analyzer", "Analyzer not available.")
            return
        
        try:
            hashes = self.worker.analyzer.calculate_file_hash(self.selected_file_entry, ['MD5', 'SHA256'])
            self.selected_file_entry.md5 = hashes.get('MD5', '')
            self.selected_file_entry.sha256 = hashes.get('SHA256', '')
            
            self.meta_md5_label.setText(hashes.get('MD5', 'Error'))
            self.meta_sha256_label.setText(hashes.get('SHA256', 'Error'))
            
            QMessageBox.information(self, "Hash Calculated", 
                f"MD5: {hashes.get('MD5', 'N/A')}\nSHA256: {hashes.get('SHA256', 'N/A')}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to calculate hash: {e}")
    
    def extract_selected_file(self):
        """Extract the selected file to disk"""
        if not self.selected_file_entry:
            QMessageBox.warning(self, "No Selection", "Please select a file first.")
            return
        
        if self.selected_file_entry.file_type == 'directory':
            QMessageBox.warning(self, "Cannot Extract", "Cannot extract directories.")
            return
        
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            QMessageBox.warning(self, "No Analyzer", "Analyzer not available.")
            return
        
        output_path, _ = QFileDialog.getSaveFileName(self, "Save File As",
            self.selected_file_entry.name, "All Files (*)")
        
        if not output_path:
            return
        
        try:
            success = self.worker.analyzer.extract_file(self.selected_file_entry, output_path)
            if success:
                QMessageBox.information(self, "Success", f"File extracted to:\n{output_path}")
            else:
                QMessageBox.warning(self, "Failed", "Failed to extract file.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Extraction failed: {e}")
    
    def recover_selected_file(self):
        """Recover a deleted file"""
        if not self.selected_file_entry:
            QMessageBox.warning(self, "No Selection", "Please select a file first.")
            return
        
        if not self.selected_file_entry.deleted:
            QMessageBox.information(self, "Not Deleted", "This file is not marked as deleted. Use 'Extract File' instead.")
            return
        
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            QMessageBox.warning(self, "No Analyzer", "Analyzer not available.")
            return
        
        output_path, _ = QFileDialog.getSaveFileName(self, "Recover Deleted File To",
            f"RECOVERED_{self.selected_file_entry.name}", "All Files (*)")
        
        if not output_path:
            return
        
        try:
            success, message = self.worker.analyzer.recover_deleted_file(self.selected_file_entry, output_path)
            if success:
                QMessageBox.information(self, "Recovery Complete", f"File recovered!\n{message}\n\nSaved to:\n{output_path}")
            else:
                QMessageBox.warning(self, "Recovery Failed", f"Could not recover file:\n{message}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Recovery failed: {e}")
    
    def extract_file_strings(self):
        """Extract printable strings from the selected file"""
        if not self.selected_file_entry:
            QMessageBox.warning(self, "No Selection", "Please select a file first.")
            return
        
        if self.selected_file_entry.file_type == 'directory':
            QMessageBox.warning(self, "Cannot Extract", "Cannot extract strings from directories.")
            return
        
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            QMessageBox.warning(self, "No Analyzer", "Analyzer not available.")
            return
        
        try:
            # Read file content
            content = self.worker.analyzer.get_file_content(self.selected_file_entry, max_bytes=1024*1024)  # 1MB max
            
            if not content:
                QMessageBox.warning(self, "Empty File", "No content to extract strings from.")
                return
            
            # Extract printable ASCII strings (min 4 characters)
            strings = re.findall(b'[\x20-\x7e]{4,}', content)
            
            # Also extract Unicode strings
            unicode_strings = re.findall(b'(?:[\x20-\x7e]\x00){4,}', content)
            
            result_text = f"Extracted strings from: {self.selected_file_entry.name}\n"
            result_text += f"File size: {self.selected_file_entry.size_human}\n"
            result_text += f"Total ASCII strings found: {len(strings)}\n"
            result_text += f"Total Unicode strings found: {len(unicode_strings)}\n"
            result_text += "=" * 60 + "\n\n"
            
            # Add ASCII strings
            result_text += "=== ASCII Strings ===\n"
            for s in strings[:500]:  # Limit to first 500
                try:
                    result_text += s.decode('ascii', errors='replace') + "\n"
                except:
                    pass
            
            if len(strings) > 500:
                result_text += f"\n... and {len(strings) - 500} more strings\n"
            
            # Show in a dialog
            dialog = QDialog(self)
            dialog.setWindowTitle(f"Strings - {self.selected_file_entry.name}")
            dialog.setMinimumSize(800, 600)
            
            dlg_layout = QVBoxLayout(dialog)
            
            text_edit = QTextEdit()
            text_edit.setReadOnly(True)
            text_edit.setFont(QFont("Courier New", 9))
            text_edit.setText(result_text)
            dlg_layout.addWidget(text_edit)
            
            # Save button
            btn_layout = QHBoxLayout()
            save_btn = QPushButton("Save to File")
            def save_strings():
                save_path, _ = QFileDialog.getSaveFileName(dialog, "Save Strings",
                    f"{self.selected_file_entry.name}_strings.txt", "Text Files (*.txt)")
                if save_path:
                    with open(save_path, 'w', encoding='utf-8') as f:
                        f.write(result_text)
                    QMessageBox.information(dialog, "Saved", f"Strings saved to:\n{save_path}")
            
            save_btn.clicked.connect(save_strings)
            btn_layout.addWidget(save_btn)
            
            close_btn = QPushButton("Close")
            close_btn.clicked.connect(dialog.close)
            btn_layout.addWidget(close_btn)
            btn_layout.addStretch()
            
            dlg_layout.addLayout(btn_layout)
            dialog.exec()
            
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to extract strings: {e}")
    
    def copy_file_path(self):
        """Copy the selected file's path to clipboard"""
        if not self.selected_file_entry:
            QMessageBox.warning(self, "No Selection", "Please select a file first.")
            return
        
        clipboard = QApplication.clipboard()
        clipboard.setText(self.selected_file_entry.path)
        self.status_bar.showMessage(f"Copied to clipboard: {self.selected_file_entry.path}", 3000)
    
    def extract_selected_ads(self):
        """Extract selected ADS entry"""
        selected = self.ads_table.selectedItems()
        if not selected:
            QMessageBox.warning(self, "No Selection", "Please select an ADS entry first.")
            return
        
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            QMessageBox.warning(self, "No Analyzer", "Analyzer not available.")
            return
        
        row = selected[0].row()
        
        # Find the ADS entry
        if row >= len(self.case.ads_entries):
            return
        
        ads_entry = self.case.ads_entries[row]
        
        safe_name = ads_entry.stream_name.replace(':', '_').replace('/', '_').replace('\\', '_')
        output_path, _ = QFileDialog.getSaveFileName(self, "Save ADS As",
            f"ADS_{safe_name}", "All Files (*)")
        
        if not output_path:
            return
        
        try:
            success, message = self.worker.analyzer.extract_ads(ads_entry, output_path)
            if success:
                QMessageBox.information(self, "Success", f"ADS extracted!\n{message}\n\nSaved to:\n{output_path}")
            else:
                QMessageBox.warning(self, "Failed", f"Could not extract ADS:\n{message}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Extraction failed: {e}")
    
    def update_nav_tree(self):
        """Update navigation tree with detailed evidence breakdown and file classifications"""
        if not self.case:
            return
        
        self.nav_tree.clear()
        
        # Root item - Case
        root = QTreeWidgetItem(self.nav_tree, [f"📁 {self.case.case_name}", "Case", ""])
        root.setExpanded(True)
        
        # Partitions section
        partitions_item = QTreeWidgetItem(root, [f"💾 Partitions", "section", str(len(self.case.partitions))])
        for p in self.case.partitions:
            part_item = QTreeWidgetItem(partitions_item, [p.description, p.file_system or "Unknown", p.size_human])
        
        # Files section with categories
        total_files = len([f for f in self.case.files if f.file_type != 'directory'])
        total_dirs = len([f for f in self.case.files if f.file_type == 'directory'])
        files_item = QTreeWidgetItem(root, [f"📂 All Files", "folder", str(total_files)])
        
        # Count by category
        categories = {}
        extensions = {}
        for f in self.case.files:
            if f.file_type != 'directory':
                cat = f.category or 'other'
                categories[cat] = categories.get(cat, 0) + 1
                
                ext = (f.extension or '(none)').lower()
                extensions[ext] = extensions.get(ext, 0) + 1
        
        # Category icons
        cat_icons = {
            'documents': '📄',
            'images': '🖼️',
            'videos': '🎬',
            'audio': '🎵',
            'archives': '📦',
            'executables': '⚙️',
            'databases': '🗄️',
            'emails': '📧',
            'web': '🌐',
            'system': '🔧',
            'other': '📎'
        }
        
        # Add categories as children
        for cat, count in sorted(categories.items(), key=lambda x: x[1], reverse=True):
            icon = cat_icons.get(cat, '📎')
            cat_item = QTreeWidgetItem(files_item, [f"{icon} {cat.title()}", "category", str(count)])
            
            # Add top extensions for this category
            cat_extensions = {}
            for f in self.case.files:
                if f.category == cat and f.file_type != 'directory':
                    ext = (f.extension or '(none)').lower()
                    cat_extensions[ext] = cat_extensions.get(ext, 0) + 1
            
            for ext, ext_count in sorted(cat_extensions.items(), key=lambda x: x[1], reverse=True)[:5]:
                QTreeWidgetItem(cat_item, [f"  {ext}", "extension", str(ext_count)])
        
        QTreeWidgetItem(files_item, [f"📁 Directories", "directory", str(total_dirs)])
        
        # File Extensions section (top 15)
        ext_item = QTreeWidgetItem(root, [f"📊 Top Extensions", "section", str(len(extensions))])
        for ext, count in sorted(extensions.items(), key=lambda x: x[1], reverse=True)[:15]:
            QTreeWidgetItem(ext_item, [f"{ext}", "extension", str(count)])
        
        # Deleted Files section
        deleted_item = QTreeWidgetItem(root, [f"🗑️ Deleted Files", "deleted", str(len(self.case.deleted_files))])
        deleted_item.setForeground(0, QColor("#dc3545"))
        
        # Add deleted file categories
        deleted_cats = {}
        for f in self.case.deleted_files:
            cat = f.category or 'other'
            deleted_cats[cat] = deleted_cats.get(cat, 0) + 1
        
        for cat, count in sorted(deleted_cats.items(), key=lambda x: x[1], reverse=True)[:5]:
            icon = cat_icons.get(cat, '📎')
            QTreeWidgetItem(deleted_item, [f"{icon} {cat.title()}", "deleted_cat", str(count)])
        
        # Hidden Files section
        hidden_item = QTreeWidgetItem(root, [f"👁️ Hidden Files", "hidden", str(len(self.case.hidden_files))])
        
        # System Files section
        system_item = QTreeWidgetItem(root, [f"🔧 System Files", "system", str(len(self.case.system_files))])
        
        # Security Findings section
        spoofed_count = len([f for f in self.case.files if f.is_spoofed])
        tampered_count = len([f for f in self.case.files if f.is_tampered])
        ads_count = len(self.case.ads_entries)
        
        security_item = QTreeWidgetItem(root, [f"🔒 Security Findings", "section", ""])
        
        spoofed_item = QTreeWidgetItem(security_item, [f"⚠️ Spoofed Files", "spoofed", str(spoofed_count)])
        if spoofed_count > 0:
            spoofed_item.setForeground(0, QColor("#ff9800"))
            # Add spoofing types
            spoofing_types = {}
            for f in self.case.files:
                if f.is_spoofed:
                    for ind in f.spoofing_indicators:
                        key = ind.split(':')[0] if ':' in ind else ind[:30]
                        spoofing_types[key] = spoofing_types.get(key, 0) + 1
            for st, sc in sorted(spoofing_types.items(), key=lambda x: x[1], reverse=True)[:3]:
                QTreeWidgetItem(spoofed_item, [f"  {st[:25]}", "indicator", str(sc)])
        
        tampered_item = QTreeWidgetItem(security_item, [f"🔴 Tampered Files", "tampered", str(tampered_count)])
        if tampered_count > 0:
            tampered_item.setForeground(0, QColor("#dc3545"))
        
        ads_nav_item = QTreeWidgetItem(security_item, [f"💾 ADS Streams", "ads", str(ads_count)])
        if ads_count > 0:
            ads_nav_item.setForeground(0, QColor("#ff9800"))
        
        # Threat Classification section
        threat_item = QTreeWidgetItem(root, [f"🎯 Threat Classification", "threats", ""])
        
        # Count threats by category
        threat_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}
        
        # Count based on file indicators
        for f in self.case.files:
            if f.is_spoofed:
                threat_counts['High'] += 1
            if f.is_tampered:
                if any('timestomp' in ind.lower() for ind in f.tampering_indicators):
                    threat_counts['High'] += 1
                else:
                    threat_counts['Medium'] += 1
            if f.has_ads:
                threat_counts['Medium'] += 1
        
        for f in self.case.deleted_files:
            if f.category == 'executables':
                threat_counts['High'] += 1
            elif any(sys in f.path.lower() for sys in ['ntuser.dat', 'sam', 'security']):
                threat_counts['Critical'] += 1
        
        crit_item = QTreeWidgetItem(threat_item, [f"🔴 Critical", "threat_level", str(threat_counts['Critical'])])
        crit_item.setForeground(0, QColor("#dc3545"))
        high_item = QTreeWidgetItem(threat_item, [f"🟠 High", "threat_level", str(threat_counts['High'])])
        high_item.setForeground(0, QColor("#fd7e14"))
        med_item = QTreeWidgetItem(threat_item, [f"🟡 Medium", "threat_level", str(threat_counts['Medium'])])
        med_item.setForeground(0, QColor("#ffc107"))
        low_item = QTreeWidgetItem(threat_item, [f"🟢 Low", "threat_level", str(threat_counts['Low'])])
        low_item.setForeground(0, QColor("#28a745"))
        
        # MITRE ATT&CK section
        if self.case.mitre_mappings:
            mitre_item = QTreeWidgetItem(root, [f"⚔️ MITRE ATT&CK", "mitre", str(len(self.case.mitre_mappings))])
            
            # Group by tactic
            tactics = {}
            for m in self.case.mitre_mappings:
                tactic = m.get('tactic', 'Unknown')
                if tactic not in tactics:
                    tactics[tactic] = []
                tactics[tactic].append(m)
            
            for tactic, mappings in sorted(tactics.items(), key=lambda x: len(x[1]), reverse=True):
                tactic_item = QTreeWidgetItem(mitre_item, [f"{tactic}", "tactic", str(len(mappings))])
                
                # Add techniques under each tactic
                techniques = {}
                for m in mappings:
                    tech_id = m.get('technique_id', 'Unknown')
                    tech_name = m.get('technique_name', 'Unknown')
                    techniques[f"{tech_id}: {tech_name}"] = techniques.get(f"{tech_id}: {tech_name}", 0) + 1
                
                for tech, tech_count in sorted(techniques.items(), key=lambda x: x[1], reverse=True)[:5]:
                    QTreeWidgetItem(tactic_item, [f"  {tech[:35]}", "technique", str(tech_count)])
        
        # CIA Assessment section
        if self.case.cia_assessment:
            cia = self.case.cia_assessment
            cia_item = QTreeWidgetItem(root, [f"🛡️ CIA Assessment", "cia", f"{cia.overall_score:.0f}"])
            
            risk_colors = {'low': '#28a745', 'medium': '#ffc107', 'high': '#fd7e14', 'critical': '#dc3545'}
            cia_item.setForeground(0, QColor(risk_colors.get(cia.risk_level, '#6c757d')))
            
            c_item = QTreeWidgetItem(cia_item, [f"Confidentiality", "score", f"{cia.confidentiality_score:.0f}"])
            i_item = QTreeWidgetItem(cia_item, [f"Integrity", "score", f"{cia.integrity_score:.0f}"])
            a_item = QTreeWidgetItem(cia_item, [f"Availability", "score", f"{cia.availability_score:.0f}"])
            
            risk_item = QTreeWidgetItem(cia_item, [f"Risk Level: {cia.risk_level.upper()}", "risk", ""])
            risk_item.setForeground(0, QColor(risk_colors.get(cia.risk_level, '#6c757d')))
        
        self.nav_tree.expandAll()
    
    def on_nav_item_clicked(self, item, column):
        """Handle navigation tree item click - navigate to relevant tab"""
        if not self.case:
            return
        
        item_type = item.text(1) if item.columnCount() > 1 else ""
        item_text = item.text(0).lower()
        
        # Use stored reference to tabs
        if hasattr(self, 'main_tabs'):
            tabs = self.main_tabs
            if 'deleted' in item_text or item_type == 'deleted' or item_type == 'deleted_cat':
                tabs.setCurrentIndex(2)  # Deleted Files tab
            elif 'hidden' in item_text or item_type == 'hidden':
                tabs.setCurrentIndex(3)  # Hidden/System tab
            elif 'system' in item_text or item_type == 'system':
                tabs.setCurrentIndex(3)  # Hidden/System tab
            elif 'ads' in item_text or item_type == 'ads':
                tabs.setCurrentIndex(4)  # ADS tab
            elif 'cia' in item_text or item_type == 'cia' or item_type == 'score' or item_type == 'risk':
                tabs.setCurrentIndex(5)  # CIA tab
            elif 'mitre' in item_text or item_type == 'mitre' or item_type == 'tactic' or item_type == 'technique':
                tabs.setCurrentIndex(6)  # MITRE tab
            elif 'threat' in item_text or item_type == 'threats' or item_type == 'threat_level':
                tabs.setCurrentIndex(7)  # Threats tab
            elif 'spoofed' in item_text or 'tampered' in item_text:
                tabs.setCurrentIndex(1)  # Files tab
                # Apply filter for spoofed/tampered
                if 'spoofed' in item_text:
                    self.show_spoofed_only.setChecked(True)
                elif 'tampered' in item_text:
                    self.show_tampered_only.setChecked(True)
            elif item_type == 'category' or item_type == 'extension' or 'files' in item_text:
                tabs.setCurrentIndex(1)  # Files tab
                # Apply category filter if category clicked
                if item_type == 'category':
                    cat_name = item_text.split()[1] if len(item_text.split()) > 1 else item_text
                    cat_name = cat_name.replace('(', '').strip().lower()
                    # Find matching category in dropdown
                    for i in range(self.category_filter.count()):
                        if self.category_filter.itemData(i) == cat_name:
                            self.category_filter.setCurrentIndex(i)
                            break
            elif 'partition' in item_type or 'overview' in item_text:
                tabs.setCurrentIndex(0)  # Overview tab
            elif 'timeline' in item_text:
                tabs.setCurrentIndex(8)  # Timeline tab
    
    def on_nav_item_double_clicked(self, item, column):
        """Handle navigation tree item double-click - expand/collapse or show details"""
        # Toggle expansion
        item.setExpanded(not item.isExpanded())
    
    def on_file_selected(self):
        """Handle file table selection"""
        selected = self.files_table.selectedItems()
        if selected and self.case:
            row = selected[0].row()
            path = self.files_table.item(row, 1).text()
            # Find the file entry
            for f in self.case.files:
                if f.path == path:
                    self.show_file_metadata(f)
                    break
    
    def on_deleted_file_selected(self):
        """Handle deleted file table selection"""
        selected = self.deleted_table.selectedItems()
        if selected and self.case:
            row = selected[0].row()
            path = self.deleted_table.item(row, 1).text()
            # Find the file entry
            for f in self.case.deleted_files:
                if f.path == path:
                    self.show_file_metadata(f)
                    break
    
    def recover_selected_deleted_file(self):
        """Recover the selected deleted file from the deleted files table"""
        selected = self.deleted_table.selectedItems()
        if not selected:
            QMessageBox.warning(self, "No Selection", "Please select a deleted file first.")
            return
        
        if not self.case:
            return
        
        row = selected[0].row()
        path = self.deleted_table.item(row, 1).text()
        
        # Find the file entry
        file_entry = None
        for f in self.case.deleted_files:
            if f.path == path:
                file_entry = f
                break
        
        if not file_entry:
            QMessageBox.warning(self, "Error", "Could not find file entry.")
            return
        
        if not self.worker or not hasattr(self.worker, 'analyzer') or not self.worker.analyzer:
            QMessageBox.warning(self, "No Analyzer", "Analyzer not available.")
            return
        
        output_path, _ = QFileDialog.getSaveFileName(self, "Recover Deleted File To",
            f"RECOVERED_{file_entry.name}", "All Files (*)")
        
        if not output_path:
            return
        
        try:
            success, message = self.worker.analyzer.recover_deleted_file(file_entry, output_path)
            if success:
                QMessageBox.information(self, "Recovery Complete", f"File recovered!\n{message}\n\nSaved to:\n{output_path}")
            else:
                QMessageBox.warning(self, "Recovery Failed", f"Could not recover file:\n{message}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Recovery failed: {e}")
    
    def filter_files(self, text: str = None):
        """Filter files table by search text and category"""
        if text is None:
            text = self.file_search.text()
        
        search_text = text.lower()
        visible_count = 0
        
        for i in range(self.files_table.rowCount()):
            name_item = self.files_table.item(i, 0)
            path_item = self.files_table.item(i, 1)
            
            if name_item is None or path_item is None:
                continue
            
            name_match = search_text in name_item.text().lower()
            path_match = search_text in path_item.text().lower()
            
            show = name_match or path_match
            if show:
                visible_count += 1
            self.files_table.setRowHidden(i, not show)
        
        self.files_count_label.setText(f"Files: {visible_count} shown")
    
    def filter_files_by_category(self):
        """Filter files table by category and other checkboxes"""
        if not self.case:
            return
        
        category_filter = self.category_filter.currentData()
        deleted_only = self.show_deleted_only.isChecked()
        spoofed_only = self.show_spoofed_only.isChecked()
        tampered_only = self.show_tampered_only.isChecked()
        ads_only = self.show_ads_only.isChecked()
        search_text = self.file_search.text().lower()
        
        visible_count = 0
        
        for i in range(self.files_table.rowCount()):
            name_item = self.files_table.item(i, 0)
            path_item = self.files_table.item(i, 1)
            category_item = self.files_table.item(i, 6)
            deleted_item = self.files_table.item(i, 7)
            ads_item = self.files_table.item(i, 8)
            spoofed_item = self.files_table.item(i, 9)
            tampered_item = self.files_table.item(i, 10)
            
            if name_item is None:
                continue
            
            show = True
            
            # Search filter
            if search_text:
                name_match = search_text in name_item.text().lower()
                path_match = path_item and search_text in path_item.text().lower()
                if not (name_match or path_match):
                    show = False
            
            # Category filter
            if show and category_filter != 'all' and category_item:
                if category_item.text().lower() != category_filter:
                    show = False
            
            # Deleted filter
            if show and deleted_only and deleted_item:
                if 'YES' not in deleted_item.text():
                    show = False
            
            # Spoofed filter
            if show and spoofed_only and spoofed_item:
                if 'YES' not in spoofed_item.text():
                    show = False
            
            # Tampered filter
            if show and tampered_only and tampered_item:
                if 'YES' not in tampered_item.text():
                    show = False
            
            # ADS filter
            if show and ads_only and ads_item:
                if 'No' in ads_item.text():
                    show = False
            
            if show:
                visible_count += 1
            self.files_table.setRowHidden(i, not show)
        
        self.files_count_label.setText(f"Files: {visible_count} shown")
    
    def export_report(self, format_type: str):
        """Export forensic report"""
        if not self.case:
            QMessageBox.warning(self, "No Data", "No analysis data to export. Open a disk image first.")
            return
        
        ext = {'html': 'HTML Files (*.html)', 'csv': 'CSV Files (*.csv)', 'json': 'JSON Files (*.json)'}
        
        file_path, _ = QFileDialog.getSaveFileName(self, "Export Report", 
            f"forensic_report.{format_type}", ext.get(format_type, 'All Files (*)'))
        
        if not file_path:
            return
        
        generator = ReportGenerator(self.case)
        
        if format_type == 'html':
            generator.generate_html_report(file_path)
        elif format_type == 'csv':
            generator.generate_csv_report(file_path)
        elif format_type == 'json':
            generator.generate_json_report(file_path)
        
        QMessageBox.information(self, "Export Complete", f"Report exported to:\n{file_path}")
    
    def run_cia_assessment(self):
        """Run CIA assessment on current case"""
        if not self.case:
            QMessageBox.warning(self, "No Data", "Load a disk image first.")
            return
        QMessageBox.information(self, "CIA Assessment", "CIA assessment already performed during analysis.")
    
    def calculate_hash(self):
        """Calculate image hash"""
        if not self.case:
            QMessageBox.warning(self, "No Data", "Load a disk image first.")
            return
        QMessageBox.information(self, "Hash Calculation", 
            f"MD5: {self.case.image_hash_md5}\nSHA256: {self.case.image_hash_sha256}")
    
    def show_about(self):
        """Show about dialog"""
        QMessageBox.about(self, "About DForensics Tool v3",
            "DForensics Tool v3\n\n"
            "A production-grade disk forensic analysis system\n"
            "for law enforcement agencies.\n\n"
            "Features:\n"
            "• E01/RAW disk image analysis\n"
            "• The Sleuth Kit integration\n"
            "• CIA Triad security assessment\n"
            "• MITRE ATT&CK framework mapping\n"
            "• Deleted file recovery\n"
            "• Automated report generation\n\n"
            "Licensed under MIT License")
    
    def _human_size(self, size: int) -> str:
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} PB"


# ============================================================================
# Main Entry Point
# ============================================================================

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='DForensics Tool v3 - Disk Forensic Analysis')
    parser.add_argument('--image', '-i', help='Path to disk image file')
    parser.add_argument('--cli', action='store_true', help='Run in CLI mode')
    parser.add_argument('--output', '-o', help='Output directory for reports')
    args = parser.parse_args()
    
    setup_logging()
    
    if args.cli and args.image:
        # CLI mode
        print("DForensics Tool v3 - CLI Mode")
        print("=" * 50)
        
        analyzer = DiskImageAnalyzer(args.image)
        analyzer.open_image()
        partitions = analyzer.detect_partitions()
        
        print(f"Found {len(partitions)} partitions")
        for p in partitions:
            print(f"  [{p.index}] {p.description} - {p.size_human} ({p.file_system})")
        
        if partitions:
            analyzer.select_partition(0)
            analyzer.scan_files()
            
            stats = analyzer.get_statistics()
            print(f"\nFiles: {stats['total_files']}")
            print(f"Directories: {stats['total_directories']}")
            print(f"Deleted: {stats['deleted_files']}")
            
            cia = analyzer.perform_cia_assessment()
            print(f"\nCIA Score: {cia.overall_score:.1f}/100 ({cia.risk_level})")
    else:
        # GUI mode
        app = QApplication(sys.argv)
        app.setStyle('Fusion')
        
        window = DForensicsMainWindow()
        window.show()
        
        if args.image:
            window.start_analysis(args.image, {
                'case_id': f"CASE-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}",
                'case_name': 'Forensic Analysis',
                'examiner': 'Unknown'
            })
        
        sys.exit(app.exec())


if __name__ == '__main__':
    main()
