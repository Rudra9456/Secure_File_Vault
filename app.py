
import io
import os
import secrets

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_file,
    session
)

from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.exceptions import InvalidTag


# ---------------------------------------
# 1. APPLICATION CONFIGURATION
# ---------------------------------------

app = Flask(__name__)

MAX_FILE_SIZE = 20 * 1024 * 1024
MAX_ENCRYPTED_FILE_SIZE = MAX_FILE_SIZE + 4096

app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY")
    or secrets.token_hex(32),

    MAX_CONTENT_LENGTH=MAX_ENCRYPTED_FILE_SIZE + 1024 * 1024,

    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False
)

# File format identifier
MAGIC = b"SFV1"


# ---------------------------------------
# 2. PASSWORD-BASED KEY GENERATION
# ---------------------------------------

def generate_key(password, salt):

    password_bytes = password.encode("utf-8")

    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1
    )

    return kdf.derive(password_bytes)


# ---------------------------------------
# 3. CSRF TOKEN GENERATION
# ---------------------------------------

@app.context_processor
def inject_csrf_token():

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return {
        "csrf_token": session["csrf_token"]
    }


@app.before_request
def protect_forms():

    if request.method == "POST":

        expected_token = session.get("csrf_token", "")

        submitted_token = request.form.get(
            "csrf_token", ""
        )

        if not expected_token or not secrets.compare_digest(
            submitted_token,
            expected_token
        ):
            flash("Security verification failed. Please try again.")

            return redirect(url_for("index"))


# ---------------------------------------
# 4. SECURITY RESPONSE HEADERS
# ---------------------------------------

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )

    response.headers["Cache-Control"] = "no-store"

    return response


# ---------------------------------------
# 5. HOMEPAGE
# ---------------------------------------

@app.route("/")
def index():

    return render_template("index.html")


# ---------------------------------------
# 6. FILE ENCRYPTION
# ---------------------------------------

@app.route("/encrypt", methods=["POST"])
def encrypt_file():

    uploaded_file = request.files.get("file")

    password = request.form.get("password", "")

    if not uploaded_file or not uploaded_file.filename:

        flash("Please select a file.")

        return redirect(url_for("index"))

    if len(password) < 12:

        flash("Password must contain at least 12 characters.")

        return redirect(url_for("index"))

    if len(password) > 1024:

        flash("Password is too long.")

        return redirect(url_for("index"))

    # Secure the original filename

    original_filename = secure_filename(
        uploaded_file.filename
    )

    if not original_filename:

        original_filename = "uploaded_file"

    filename_bytes = original_filename.encode("utf-8")

    # Read the uploaded file with a size limit

    file_data = uploaded_file.read(MAX_FILE_SIZE + 1)

    if len(file_data) > MAX_FILE_SIZE:

        flash("File size must not exceed 20 MB.")

        return redirect(url_for("index"))

    # Store filename inside the encrypted data

    plaintext = (
        len(filename_bytes).to_bytes(2, "big")
        + filename_bytes
        + file_data
    )

    # Generate a random salt and nonce

    salt = os.urandom(16)

    nonce = os.urandom(12)

    # Generate encryption key from password

    key = generate_key(password, salt)

    # Encrypt using AES-256-GCM

    encrypted_content = AESGCM(key).encrypt(
        nonce,
        plaintext,
        None
    )

    # Construct encrypted file format

    encrypted_file = (
        MAGIC
        + salt
        + nonce
        + encrypted_content
    )

    # Return encrypted file to the user

    return send_file(
        io.BytesIO(encrypted_file),
        mimetype="application/octet-stream",
        as_attachment=True,
        download_name=original_filename + ".sfv",
        max_age=0
    )


# ---------------------------------------
# 7. FILE DECRYPTION
# ---------------------------------------

@app.route("/decrypt", methods=["POST"])
def decrypt_file():

    uploaded_file = request.files.get("file")

    password = request.form.get("password", "")

    if not uploaded_file or not uploaded_file.filename:

        flash("Please select an encrypted file.")

        return redirect(url_for("index"))

    if len(password) > 1024:

        flash("Invalid password.")

        return redirect(url_for("index"))

    # Read encrypted file with a size limit

    encrypted_data = uploaded_file.read(
        MAX_ENCRYPTED_FILE_SIZE + 1
    )

    if len(encrypted_data) > MAX_ENCRYPTED_FILE_SIZE:

        flash("Encrypted file exceeds the allowed size.")

        return redirect(url_for("index"))

    # Check file format

    minimum_size = 4 + 16 + 12 + 16 + 2 + 1

    if (
        len(encrypted_data) < minimum_size
        or not encrypted_data.startswith(MAGIC)
    ):

        flash("Invalid Secure File Vault file.")

        return redirect(url_for("index"))

    try:

        # Extract salt, nonce and encrypted content

        salt = encrypted_data[4:20]

        nonce = encrypted_data[20:32]

        ciphertext = encrypted_data[32:]

        # Generate the same key using the password

        key = generate_key(password, salt)

        # Decrypt and verify authenticity

        decrypted_data = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            None
        )

        # Extract original filename

        if len(decrypted_data) < 2:

            raise ValueError("Invalid encrypted data.")

        filename_length = int.from_bytes(
            decrypted_data[:2],
            "big"
        )

        if (
            filename_length == 0
            or filename_length > len(decrypted_data) - 2
        ):

            raise ValueError("Invalid filename data.")

        filename_bytes = decrypted_data[
            2:2 + filename_length
        ]

        original_filename = secure_filename(
            filename_bytes.decode("utf-8")
        )

        if not original_filename:

            original_filename = "decrypted_file"

        # Extract original file contents

        original_file = decrypted_data[
            2 + filename_length:
        ]

        # Return decrypted file

        return send_file(
            io.BytesIO(original_file),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=original_filename,
            max_age=0
        )

    except InvalidTag:

        flash(
            "Decryption failed. The password is incorrect "
            "or the encrypted file has been modified."
        )

        return redirect(url_for("index"))

    except (ValueError, UnicodeDecodeError):

        flash("The encrypted file is invalid or corrupted.")

        return redirect(url_for("index"))


# ---------------------------------------
# 8. FILE SIZE ERROR HANDLING
# ---------------------------------------

@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(error):

    flash("Uploaded file exceeds the allowed size.")

    return redirect(url_for("index"))


# ---------------------------------------
# 9. START APPLICATION
# ---------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
