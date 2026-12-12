
# Context-Aware Login Threat Detection System

## Project Description

A Flask-based university login security system that monitors
authentication activity and identifies suspicious login behavior.

## Features

- Student and administrator login
- Password hashing
- Authentication event recording
- Brute-force detection
- Successful login after repeated failures detection
- New device detection
- Unusual login time detection
- Multiple IP address detection
- Risk scoring
- Security incident generation
- Administrator dashboard

## Technologies

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript

## Installation

Create a virtual environment:

python -m venv .venv

Activate it on Windows PowerShell:

.\.venv\Scripts\Activate.ps1

Install requirements:

pip install -r requirements.txt

Run the application:

python app.py

Open:

http://127.0.0.1:5000

## Demonstration accounts

Student:
Username: student101
Password: StudentDemo!23

Second student:
Username: student102
Password: StudentDemo!23

Administrator:
Username: admin001
Password: AdminDemo!23

## Risk Levels

Low: 0-29

Medium: 30-59

High: 60-100

## Important

This is an educational demonstration prototype.
Use proper security configuration before any real deployment.
