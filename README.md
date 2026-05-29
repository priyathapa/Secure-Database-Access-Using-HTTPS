# Secure HTTPS-Based Database Access with SQL Injection Protection

## Overview

This project demonstrates how to securely access a database through a web application using HTTPS. The implementation focuses on protecting user credentials and preventing common web security threats such as SQL injection attacks.

## Security Features

* HTTPS communication using TLS certificates
* Secure PostgreSQL database connection with SSL
* Parameterized SQL queries to prevent SQL injection
* Password hashing and verification using bcrypt
* Login rate limiting to reduce brute-force attacks
* Environment variables for sensitive configuration data
* Input validation and error handling

## Technologies Used

* Node.js
* Express.js
* PostgreSQL
* bcrypt
* Helmet
* express-rate-limit
* HTTPS/TLS

## Purpose

The purpose of this project is to demonstrate secure database access practices in response to a scenario involving phishing attacks and SQL injection vulnerabilities. The application uses multiple layers of security to protect user credentials and database resources.

