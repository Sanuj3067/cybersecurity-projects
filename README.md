# 🔐 StegoCrypt — Hidden Message Studio

A full-stack steganography tool built with **Python (Flask)** backend and a beautiful **HTML/CSS** frontend. Run it directly in VS Code.

---

## 📁 Project Structure

```
stegocrypt_vscode/
├── app.py                  ← Flask backend (all algorithms)
├── requirements.txt        ← Python dependencies
├── templates/
│   └── index.html          ← Frontend HTML
├── static/
│   ├── css/style.css       ← Styling
│   └── js/app.js           ← Frontend logic
├── uploads/                ← Temp uploads (auto-created)
├── outputs/                ← Output files (auto-created)
└── .vscode/
    └── launch.json         ← VS Code run config
```

---

## 🚀 How to Run in VS Code

### Step 1 — Open the project folder
```
File → Open Folder → select stegocrypt_vscode/
```

### Step 2 — Create a virtual environment (recommended)
Open the **VS Code Terminal** (`Ctrl + `` ` ``) and run:

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Mac / Linux
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install dependencies
```bash
pip install -r requirements.txt
```

> ⚠️ `opencv-python` is only needed for Video mode. If you don't need video, you can skip it:
> ```bash
> pip install flask Pillow numpy werkzeug
> ```

### Step 4 — Run the app

**Option A — Terminal:**
```bash
python app.py
```

**Option B — VS Code Debugger:**
- Press `F5` or go to `Run → Start Debugging`
- Select "Run StegoCrypt"

### Step 5 — Open in browser
Visit: **http://127.0.0.1:5000**

---

## 🧠 Algorithms Used

| Mode | Algorithm | How It Works |
|------|-----------|-------------|
| **Image** | LSB (Least Significant Bit) | Hides 1 bit per R/G/B channel of each pixel. 1/256 brightness change — invisible. |
| **Audio** | PCM LSB | Modifies the last bit of each 16-bit WAV sample. ±1 amplitude change — inaudible. |
| **Video** | Frame LSB | Extracts the first video frame, applies image LSB, outputs a stego PNG. |
| **Text** | Zero-Width Characters (ZWC) | Inserts invisible Unicode characters (U+200B, U+200C, U+200D, U+FEFF) between words. |

### 🔐 Encryption
All modes support optional **XOR encryption** with a password-derived key using SHA-256 key stretching.

---

## 📝 Usage Tips

- **Image**: Always encode to PNG (lossless). JPEG compression destroys LSB data.
- **Audio**: Only 16-bit PCM WAV files are supported.
- **Video**: Output is a single PNG frame — share the PNG to share the hidden message.
- **Text**: Always copy-paste the stego text (don't re-type it) to preserve invisible characters.

---

## 🛑 Stop the server
Press `Ctrl + C` in the terminal.
