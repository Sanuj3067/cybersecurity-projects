"""
StegoCrypt — Hidden Message Studio
Flask Backend with full steganography engine
Run: python app.py
"""

import os
import io
import math
import struct
import wave
import hashlib
import numpy as np
from flask import Flask, request, jsonify, send_file, render_template, send_from_directory
from PIL import Image
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 64 * 1024 * 1024  # 64MB max upload
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['OUTPUT_FOLDER'] = 'outputs'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['OUTPUT_FOLDER'], exist_ok=True)

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'bmp', 'webp', 'wav', 'mp4', 'avi', 'mov', 'txt'}

# ══════════════════════════════════════════════════════
#  CORE CRYPTOGRAPHIC UTILITIES
# ══════════════════════════════════════════════════════

MAGIC_HEADER = b'\xDE\xAD\xBE\xEF'   # 4-byte magic to verify stego files
DELIMITER    = '\x00\x01\x02\x03'    # End-of-message sentinel


def derive_key(password: str, length: int) -> bytes:
    """Derive a cryptographic key from a password using SHA-256 stretching."""
    if not password:
        return bytes(length)
    key = hashlib.sha256(password.encode()).digest()
    full = b''
    while len(full) < length:
        full += hashlib.sha256(key + len(full).to_bytes(4, 'big')).digest()
    return full[:length]


def xor_encrypt(data: bytes, password: str) -> bytes:
    """XOR encrypt bytes with a password-derived key."""
    if not password:
        return data
    key = derive_key(password, len(data))
    return bytes(a ^ b for a, b in zip(data, key))


def build_payload(message: str, password: str = '') -> bytes:
    """
    Build the full binary payload:
    [MAGIC 4B] [LENGTH 4B] [XOR-ENCRYPTED MESSAGE]
    """
    msg_bytes = message.encode('utf-8')
    if password:
        msg_bytes = xor_encrypt(msg_bytes, password)
    length = len(msg_bytes)
    return MAGIC_HEADER + struct.pack('>I', length) + msg_bytes


def extract_payload(data: bytes, password: str = '') -> str:
    """Extract and decrypt message from raw bytes payload."""
    if len(data) < 8 or data[:4] != MAGIC_HEADER:
        return None
    length = struct.unpack('>I', data[4:8])[0]
    if length > len(data) - 8 or length > 10_000_000:
        return None
    msg_bytes = data[8:8 + length]
    if password:
        msg_bytes = xor_encrypt(msg_bytes, password)
    try:
        return msg_bytes.decode('utf-8')
    except UnicodeDecodeError:
        return None


def bytes_to_bits(data: bytes) -> list:
    """Convert bytes to a list of bits (MSB first)."""
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: list) -> bytes:
    """Convert a list of bits back to bytes."""
    result = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        result.append(byte)
    return bytes(result)


# ══════════════════════════════════════════════════════
#  IMAGE STEGANOGRAPHY — LSB (Least Significant Bit)
# ══════════════════════════════════════════════════════

def image_encode(image_file, message: str, password: str = '') -> io.BytesIO:
    """
    LSB Image Steganography:
    - Converts image to RGB
    - Embeds payload bits into the LSB of each R, G, B channel
    - Capacity = width × height × 3 / 8 bytes
    - Output: lossless PNG (JPEG would destroy LSB data)
    """
    img = Image.open(image_file).convert('RGB')
    pixels = np.array(img, dtype=np.uint8)

    payload = build_payload(message, password)
    bits = bytes_to_bits(payload)

    total_pixels = pixels.shape[0] * pixels.shape[1]
    max_bits = total_pixels * 3
    if len(bits) > max_bits:
        raise ValueError(f"Message too long! Max {max_bits // 8} bytes, got {len(payload)} bytes")

    flat = pixels.flatten()
    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit

    stego = flat.reshape(pixels.shape)
    out = io.BytesIO()
    Image.fromarray(stego, 'RGB').save(out, format='PNG')
    out.seek(0)
    return out, {
        'dimensions': f"{img.width}×{img.height}",
        'capacity': f"{(total_pixels * 3) // 8:,} bytes",
        'used': f"{len(message)} chars ({round(len(message) / ((total_pixels * 3) // 8) * 100, 1)}%)"
    }


def image_decode(image_file, password: str = '') -> str:
    """Extract hidden message from LSB-encoded image."""
    img = Image.open(image_file).convert('RGB')
    flat = np.array(img).flatten()

    # Extract all LSBs
    bits = [int(v) & 1 for v in flat]

    # Read header first (8 bytes = 64 bits) to get length
    header_bytes = bits_to_bytes(bits[:64])
    if header_bytes[:4] != MAGIC_HEADER:
        raise ValueError("No hidden message found in this image.")

    length = struct.unpack('>I', header_bytes[4:8])[0]
    total_bits = (8 + length) * 8
    if total_bits > len(bits):
        raise ValueError("Corrupted data or wrong file.")

    payload = bits_to_bytes(bits[:total_bits])
    msg = extract_payload(payload, password)
    if msg is None:
        raise ValueError("Failed to decode — wrong password or corrupted data.")
    return msg


# ══════════════════════════════════════════════════════
#  AUDIO STEGANOGRAPHY — LSB on 16-bit PCM WAV
# ══════════════════════════════════════════════════════

def audio_encode(audio_file, message: str, password: str = '') -> io.BytesIO:
    """
    Audio LSB Steganography:
    - Reads 16-bit PCM WAV samples
    - Embeds 1 bit per sample in the LSB
    - Inaudible: changes amplitude by ±1 out of 32767
    - Capacity = num_samples / 8 bytes
    """
    with wave.open(audio_file, 'rb') as wf:
        params = wf.getparams()
        frames = wf.readframes(wf.getnframes())

    if params.sampwidth != 2:
        raise ValueError("Only 16-bit PCM WAV files are supported.")

    fmt = f'<{len(frames)//2}h'
    samples = list(struct.unpack(fmt, frames))

    payload = build_payload(message, password)
    bits = bytes_to_bits(payload)

    if len(bits) > len(samples):
        raise ValueError(f"Message too long! Max {len(samples) // 8} bytes")

    for i, bit in enumerate(bits):
        samples[i] = (samples[i] & ~1) | bit

    new_frames = struct.pack(fmt, *samples)
    out = io.BytesIO()
    with wave.open(out, 'wb') as wf_out:
        wf_out.setparams(params)
        wf_out.writeframes(new_frames)
    out.seek(0)

    duration = params.nframes / params.framerate
    return out, {
        'duration': f"{duration:.2f}s",
        'sample_rate': f"{params.framerate:,} Hz",
        'capacity': f"{len(samples) // 8:,} bytes",
        'channels': str(params.nchannels)
    }


def audio_decode(audio_file, password: str = '') -> str:
    """Extract hidden message from LSB-encoded WAV."""
    with wave.open(audio_file, 'rb') as wf:
        if wf.getsampwidth() != 2:
            raise ValueError("Only 16-bit PCM WAV files supported.")
        frames = wf.readframes(wf.getnframes())

    samples = struct.unpack(f'<{len(frames)//2}h', frames)
    bits = [s & 1 for s in samples]

    header_bytes = bits_to_bytes(bits[:64])
    if header_bytes[:4] != MAGIC_HEADER:
        raise ValueError("No hidden message found in this audio file.")

    length = struct.unpack('>I', header_bytes[4:8])[0]
    total_bits = (8 + length) * 8
    payload = bits_to_bytes(bits[:total_bits])
    msg = extract_payload(payload, password)
    if msg is None:
        raise ValueError("Failed to decode — wrong password or corrupted data.")
    return msg


# ══════════════════════════════════════════════════════
#  VIDEO STEGANOGRAPHY — Frame LSB (first frame as PNG)
# ══════════════════════════════════════════════════════

def video_encode(video_file, message: str, password: str = '') -> io.BytesIO:
    """
    Video Frame LSB Steganography:
    - Extracts the first frame of the video
    - Applies LSB steganography to the frame (RGB channels only, skip alpha)
    - Saves result as PNG (lossless)
    - To decode: use video_decode on the extracted PNG
    """
    try:
        import cv2
    except ImportError:
        raise ImportError("OpenCV required: pip install opencv-python")

    temp_path = os.path.join(app.config['UPLOAD_FOLDER'], 'temp_video.mp4')
    video_file.save(temp_path)

    cap = cv2.VideoCapture(temp_path)
    ret, frame = cap.read()
    fps = cap.get(cv2.CAP_PROP_FPS)
    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    cap.release()

    if not ret:
        raise ValueError("Could not read video frame.")

    # frame is BGR in OpenCV, convert to RGB
    frame_rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
    h, w, c = frame_rgb.shape

    payload = build_payload(message, password)
    bits = bytes_to_bits(payload)

    flat = frame_rgb.flatten()
    max_bits = len(flat)
    if len(bits) > max_bits:
        raise ValueError(f"Message too long for this frame! Max {max_bits // 8} bytes")

    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit

    stego_frame = flat.reshape(h, w, c)
    out = io.BytesIO()
    Image.fromarray(stego_frame, 'RGB').save(out, format='PNG')
    out.seek(0)

    duration = total_frames / fps if fps else 0
    return out, {
        'frame_size': f"{w}×{h}",
        'fps': f"{fps:.1f}",
        'duration': f"{duration:.1f}s",
        'capacity': f"{(h * w * 3) // 8:,} bytes"
    }


def video_decode(frame_file, password: str = '') -> str:
    """Extract hidden message from a stego PNG frame."""
    img = Image.open(frame_file).convert('RGB')
    flat = np.array(img).flatten()
    bits = [int(v) & 1 for v in flat]

    header_bytes = bits_to_bytes(bits[:64])
    if header_bytes[:4] != MAGIC_HEADER:
        raise ValueError("No hidden message found in this frame.")

    length = struct.unpack('>I', header_bytes[4:8])[0]
    total_bits = (8 + length) * 8
    payload = bits_to_bytes(bits[:total_bits])
    msg = extract_payload(payload, password)
    if msg is None:
        raise ValueError("Failed to decode — wrong password or corrupted data.")
    return msg


# ══════════════════════════════════════════════════════
#  TEXT STEGANOGRAPHY — Zero-Width Characters (ZWC)
# ══════════════════════════════════════════════════════

ZW_MAP = {
    '00': '\u200B',   # zero-width space
    '01': '\u200C',   # zero-width non-joiner
    '10': '\u200D',   # zero-width joiner
    '11': '\uFEFF',   # zero-width no-break space
}
ZW_REVERSE = {v: k for k, v in ZW_MAP.items()}


def text_encode(cover_text: str, message: str, password: str = '') -> str:
    """
    Text Zero-Width Character Steganography:
    - Uses 4 different zero-width Unicode characters to encode 2 bits each
    - Invisible to humans in any text editor or messenger
    - Inserts ZWC sequences between words of the cover text
    - Capacity = (word_gaps × 2) / 8 bytes
    """
    payload = build_payload(message, password)
    bits = bytes_to_bits(payload)
    bit_str = ''.join(str(b) for b in bits)

    # Pad to multiple of 2
    if len(bit_str) % 2:
        bit_str += '0'

    pairs = [bit_str[i:i+2] for i in range(0, len(bit_str), 2)]

    words = cover_text.split(' ')
    gaps = len(words) - 1

    if len(pairs) > gaps:
        raise ValueError(
            f"Cover text too short! Need ≥{len(pairs)+1} words, "
            f"have {len(words)}. Need ~{math.ceil(len(pairs)/4)} sentences."
        )

    result = words[0]
    for i, pair in enumerate(pairs):
        zwc = ZW_MAP.get(pair, '\u200B')
        result += ' ' + zwc + words[i + 1]
    for i in range(len(pairs) + 1, len(words)):
        result += ' ' + words[i]

    cap_bytes = (gaps * 2) // 8
    return result, {
        'cover_words': str(len(words)),
        'capacity': f"{cap_bytes} bytes",
        'pairs_used': f"{len(pairs)} of {gaps}",
        'zwc_chars': str(len(pairs))
    }


def text_decode(stego_text: str, password: str = '') -> str:
    """Extract hidden message from zero-width character stego text."""
    bit_str = ''
    for ch in stego_text:
        if ch in ZW_REVERSE:
            bit_str += ZW_REVERSE[ch]

    if len(bit_str) < 64:
        raise ValueError("No hidden message detected. Ensure you pasted the full stego text.")

    bits = [int(b) for b in bit_str]
    header_bytes = bits_to_bytes(bits[:64])
    if header_bytes[:4] != MAGIC_HEADER:
        raise ValueError("No hidden message found. Verify the text contains invisible characters.")

    length = struct.unpack('>I', header_bytes[4:8])[0]
    total_bits = (8 + length) * 8
    if total_bits > len(bits):
        raise ValueError("Incomplete data — text may have been truncated.")

    payload = bits_to_bytes(bits[:total_bits])
    msg = extract_payload(payload, password)
    if msg is None:
        raise ValueError("Failed to decode — wrong password or corrupted text.")
    return msg


# ══════════════════════════════════════════════════════
#  FLASK ROUTES
# ══════════════════════════════════════════════════════

@app.route('/')
def index():
    return render_template('index.html')


# ─── IMAGE ───────────────────────────────────────────

@app.route('/api/image/encode', methods=['POST'])
def api_image_encode():
    try:
        file = request.files.get('image')
        message = request.form.get('message', '')
        password = request.form.get('password', '')
        if not file or not message:
            return jsonify({'error': 'Image and message required'}), 400

        out, stats = image_encode(file, message, password)
        return send_file(out, mimetype='image/png',
                         as_attachment=True, download_name='stego_image.png'), \
               200, {'X-Stats': str(stats)}
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/image/encode_info', methods=['POST'])
def api_image_encode_info():
    """Return stats + base64 preview without downloading."""
    try:
        import base64
        file = request.files.get('image')
        message = request.form.get('message', '')
        password = request.form.get('password', '')
        if not file or not message:
            return jsonify({'error': 'Image and message required'}), 400

        out, stats = image_encode(file, message, password)
        b64 = base64.b64encode(out.read()).decode()
        return jsonify({'success': True, 'stats': stats, 'file_b64': b64, 'filename': 'stego_image.png'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/image/decode', methods=['POST'])
def api_image_decode():
    try:
        file = request.files.get('image')
        password = request.form.get('password', '')
        if not file:
            return jsonify({'error': 'Image required'}), 400
        msg = image_decode(file, password)
        return jsonify({'success': True, 'message': msg})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


# ─── AUDIO ───────────────────────────────────────────

@app.route('/api/audio/encode_info', methods=['POST'])
def api_audio_encode_info():
    try:
        import base64
        file = request.files.get('audio')
        message = request.form.get('message', '')
        password = request.form.get('password', '')
        if not file or not message:
            return jsonify({'error': 'Audio and message required'}), 400

        out, stats = audio_encode(file, message, password)
        b64 = base64.b64encode(out.read()).decode()
        return jsonify({'success': True, 'stats': stats, 'file_b64': b64, 'filename': 'stego_audio.wav'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/audio/decode', methods=['POST'])
def api_audio_decode():
    try:
        file = request.files.get('audio')
        password = request.form.get('password', '')
        if not file:
            return jsonify({'error': 'Audio file required'}), 400
        msg = audio_decode(file, password)
        return jsonify({'success': True, 'message': msg})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


# ─── VIDEO ───────────────────────────────────────────

@app.route('/api/video/encode_info', methods=['POST'])
def api_video_encode_info():
    try:
        import base64
        file = request.files.get('video')
        message = request.form.get('message', '')
        password = request.form.get('password', '')
        if not file or not message:
            return jsonify({'error': 'Video and message required'}), 400

        out, stats = video_encode(file, message, password)
        b64 = base64.b64encode(out.read()).decode()
        return jsonify({'success': True, 'stats': stats, 'file_b64': b64, 'filename': 'stego_frame.png'})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/video/decode', methods=['POST'])
def api_video_decode():
    try:
        file = request.files.get('frame')
        password = request.form.get('password', '')
        if not file:
            return jsonify({'error': 'Frame PNG required'}), 400
        msg = video_decode(file, password)
        return jsonify({'success': True, 'message': msg})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


# ─── TEXT ────────────────────────────────────────────

@app.route('/api/text/encode', methods=['POST'])
def api_text_encode():
    try:
        data = request.json
        cover = data.get('cover_text', '')
        message = data.get('message', '')
        password = data.get('password', '')
        if not cover or not message:
            return jsonify({'error': 'Cover text and message required'}), 400
        stego_text, stats = text_encode(cover, message, password)
        return jsonify({'success': True, 'stego_text': stego_text, 'stats': stats})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/text/decode', methods=['POST'])
def api_text_decode():
    try:
        data = request.json
        stego = data.get('stego_text', '')
        password = data.get('password', '')
        if not stego:
            return jsonify({'error': 'Stego text required'}), 400
        msg = text_decode(stego, password)
        return jsonify({'success': True, 'message': msg})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


# ─── CAPACITY CHECK ───────────────────────────────────

@app.route('/api/capacity/image', methods=['POST'])
def api_image_capacity():
    try:
        file = request.files.get('image')
        if not file:
            return jsonify({'error': 'No file'}), 400
        img = Image.open(file).convert('RGB')
        w, h = img.size
        cap = (w * h * 3) // 8
        return jsonify({'capacity': cap, 'dimensions': f"{w}×{h}"})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/capacity/audio', methods=['POST'])
def api_audio_capacity():
    try:
        file = request.files.get('audio')
        if not file:
            return jsonify({'error': 'No file'}), 400
        with wave.open(file, 'rb') as wf:
            n = wf.getnframes()
            sr = wf.getframerate()
            dur = n / sr
            cap = n // 8
        return jsonify({'capacity': cap, 'duration': round(dur, 2), 'sample_rate': sr})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


if __name__ == '__main__':
    print("\n" + "═" * 55)
    print("  🔐 StegoCrypt — Hidden Message Studio")
    print("  Running at: http://127.0.0.1:5000")
    print("  Press Ctrl+C to stop")
    print("═" * 55 + "\n")
    app.run(debug=True, port=5000)
