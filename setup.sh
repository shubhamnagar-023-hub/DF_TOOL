#!/bin/bash
# DForensics Tool v3 - Setup Script
# Creates a virtual environment and installs dependencies

set -e

echo "=============================================="
echo "DForensics Tool v3 - Setup Script"
echo "=============================================="

# Determine Python command
if command -v python3 &> /dev/null; then
    PYTHON_CMD="python3"
elif command -v python &> /dev/null; then
    PYTHON_CMD="python"
else
    echo "ERROR: Python not found. Please install Python 3.8 or later."
    exit 1
fi

echo "Using Python: $PYTHON_CMD"
$PYTHON_CMD --version

# Create virtual environment
VENV_DIR="venv"
echo ""
echo "Creating virtual environment in '$VENV_DIR'..."

if [ -d "$VENV_DIR" ]; then
    echo "Virtual environment already exists. Removing and recreating..."
    rm -rf "$VENV_DIR"
fi

$PYTHON_CMD -m venv "$VENV_DIR"

# Activate virtual environment - use more portable detection method
echo "Activating virtual environment..."
if [ -f "$VENV_DIR/Scripts/activate" ]; then
    # Windows (Git Bash, MSYS, Cygwin)
    source "$VENV_DIR/Scripts/activate"
elif [ -f "$VENV_DIR/bin/activate" ]; then
    # Linux/macOS
    source "$VENV_DIR/bin/activate"
else
    echo "ERROR: Could not find activation script in virtual environment."
    exit 1
fi

# Upgrade pip
echo ""
echo "Upgrading pip..."
pip install --upgrade pip

# Install dependencies
echo ""
echo "Installing Python dependencies..."
pip install -r requirements.txt

echo ""
echo "=============================================="
echo "Setup Complete!"
echo "=============================================="
echo ""
echo "To activate the virtual environment, run:"
if [ -f "$VENV_DIR/Scripts/activate" ]; then
    echo "  source venv/Scripts/activate"
else
    echo "  source venv/bin/activate"
fi
echo ""
echo "Then run the tool with:"
echo "  python DForensics_Tool.py"
echo ""
echo "To deactivate the virtual environment later, run:"
echo "  deactivate"
echo ""
