# GaltChat

Private communication.

A cybersecurity portfolio project developed under GaltLabs.

## Overview

GaltChat is a messaging application designed to provide 
private communication through client-side encryption.

The project explores full-stack development, cryptography,
networking, authentication and secure database management.

## Implemented Features

- User registration
- User authentication
- Scrypt password hashing
- Salted password storage
- Signed login sessions
- SQLite database
- Parameterized SQL queries
- Server-side input validation
- Responsive dark-mode interface

## Planned Features

- Private messaging
- End-to-end encryption
- Public and private key management
- Real-time communication
- Conversation history
- User search
- Identity verification

## Technology Stack

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- Git

## Installation

Create a Python virtual environment:

    python3 -m venv .venv

Activate the environment:

    source .venv/bin/activate

Install dependencies:

    pip install -r requirements.txt

Initialize the database:

    python database.py

Start the application:

    python app.py

Open http://127.0.0.1:8000 in your browser.

## Security Notice

GaltChat is an educational cybersecurity project currently
under development. It has not undergone an independent
security audit and should not be used for sensitive
communications.

## GaltLabs

Privacy engineered.