
# Secure File Vault
### File Encryption and Decryption System

## 1. Project Overview

Secure File Vault is a cybersecurity web application developed using Python and Flask. It protects sensitive files by encrypting them with AES-256-GCM encryption.

Users can upload files, enter a password, encrypt their files and download the encrypted version. They can also restore their original files by providing the correct password.

## 2. Problem Statement

Sensitive files are often stored or transferred without proper protection. This increases the risk of unauthorized access and data exposure.

Secure File Vault addresses this problem by providing password-based file encryption and decryption.

## 3. Main Features

- File Upload: Allows users to select files for encryption and decryption.
- File Encryption: Encrypts files using AES-256-GCM.
- File Decryption: Restores original files using the correct password.
- Password-Based Key Generation: Uses Scrypt to derive encryption keys.
- Integrity Verification: Detects incorrect passwords and modified encrypted files.
- File Download: Allows users to download encrypted and decrypted files.
- CSRF Protection: Protects application forms against unauthorized cross-site requests.
- File Size Validation: Supports files up to 20 MB before encryption.

## 4. Technology Stack

- Python
- Flask
- HTML
- CSS
- AES-256-GCM
- Scrypt
- Cryptography Library
- Visual Studio Code

## 5. Project Structure

Secure_File_Vault/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── templates/
│   └── index.html
│
├── static/
│   └── style.css
│
└── screenshots/

## 6. Installation and Setup

Step 1: Clone the repository.

Step 2: Open the project folder in VS Code.

Step 3: Create a virtual environment.

python -m venv .venv

Step 4: Activate the virtual environment on Windows.

.venv\Scripts\Activate.ps1

Step 5: Install the required libraries.

python -m pip install -r requirements.txt

Step 6: Start the application.

python app.py

Step 7: Open the following address in your browser.

http://127.0.0.1:5000

## 7. How to Use

### File Encryption

1. Open the Secure File Vault website.
2. Select a file under Encrypt Your File.
3. Enter a password containing at least 12 characters.
4. Click Encrypt File.
5. Download the generated .sfv encrypted file.

### File Decryption

1. Select the encrypted .sfv file.
2. Enter the original encryption password.
3. Click Decrypt File.
4. Download the restored original file.

An incorrect password or modified encrypted file will cause decryption to fail.

## 8. Security Implementation

- AES-256-GCM provides authenticated file encryption.
- Scrypt derives encryption keys from user passwords.
- Random salts and nonces are generated for encryption.
- CSRF tokens protect form submissions.
- Secure filename handling reduces filename-based path traversal risks.
- Security response headers provide additional browser protection.

## 9. Testing

The application has been tested for:

- Successful file encryption.
- Successful file decryption.
- Incorrect password rejection.
- Encrypted file handling.

## 10. Future Scope

- Multi-user authentication.
- Secure cloud storage integration.
- Mobile application development.
- File activity monitoring.
- Advanced security monitoring and reporting.

## 11. Project Purpose

This project is developed as an academic cybersecurity capstone project to demonstrate practical file encryption, password-based key derivation and data protection.
