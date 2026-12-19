# GaltChat

**Private communication.**

A privacy-focused encrypted messaging application developed
under GaltLabs.

## Overview

GaltChat is a full-stack messaging application that implements
client-side encryption, cryptographic key agreement, secure
authentication and persistent conversations.

Messages are encrypted in the sender's browser before being
transmitted to the server and decrypted in the recipient's
browser.

## Features

- User registration and authentication
- Scrypt password hashing with random salts
- Client-side message encryption
- ECDH P-256 cryptographic key agreement
- HKDF-SHA-256 key derivation
- AES-256-GCM authenticated encryption
- Persistent cryptographic key storage using IndexedDB
- SHA-256 public key fingerprints
- Trusted public key pinning
- Encrypted conversation history
- Automatic message retrieval
- Persistent conversation sidebar
- User search
- API rate limiting
- Cross-origin request protection
- Content Security Policy
- Responsive dark-mode interface

## Technology Stack

| Technology | Purpose |
|------------|---------|
| Python | Backend development |
| Flask | Web framework and REST API |
| SQLite | Server-side database |
| JavaScript | Client-side application logic |
| Web Crypto API | Cryptographic operations |
| IndexedDB | Local cryptographic key storage |
| HTML/CSS | User interface |
| Flask-Limiter | API rate limiting |
| Git | Version control |

## Security Architecture

GaltChat combines asymmetric key agreement and symmetric
authenticated encryption.

1. Each user generates an ECDH P-256 key pair.
2. Private keys remain in browser-local storage.
3. Public keys are registered with the server.
4. ECDH establishes a shared secret between users.
5. HKDF derives a 256-bit AES encryption key.
6. Messages are encrypted using AES-256-GCM.
7. The server stores ciphertext and nonces.
8. Recipients decrypt messages locally.

The server retains communication metadata, including sender IDs,
recipient IDs and timestamps.

## Installation

Clone the repository:

```bash
git clone https://github.com/romanavagimov/GaltChat.git
cd GaltChat
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create a .env file containing a randomly generated SECRET_KEY
and set PRODUCTION=0 for local development.

Initialize the database:

```bash
python database.py
```

Start the application:

```bash
python app.py
```

Open http://127.0.0.1:8000 in your browser.

## Security Testing

Development testing includes:

- Password verification
- Unauthorized API access rejection
- Cross-origin request rejection
- Login rate limiting
- Ciphertext tampering detection
- Shared encryption key derivation
- Encrypted database storage
- Cryptographic key persistence

## Known Limitations

- No forward secrecy
- No multi-device key synchronization
- No private key recovery mechanism
- Browser-local identity verification
- Polling instead of WebSockets
- In-memory rate limiting
- Conversation retrieval limited to the latest 200 messages
- No independent security audit

GaltChat is an educational cybersecurity portfolio project.
It should not be used for sensitive communications or considered
a production-grade alternative to audited messaging protocols.

## Author

Roman Avagimov

## GaltLabs

Privacy engineered.