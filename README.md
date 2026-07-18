<img width="460" height="118" alt="image" src="https://github.com/user-attachments/assets/a76c9bb3-a7fe-4836-89bd-95b6194287cb" /># Thom - Custom Vulnerability Scanner

A Python-based automated vulnerability scanner designed to identify common security weaknesses in web applications by performing a series of intelligent security assessments. The project aims to provide security researchers, developers, students, and penetration testers with a lightweight and extensible platform for evaluating the security posture of web applications while promoting secure development practices.

Unlike traditional vulnerability scanners that rely solely on signature matching, this scanner performs active testing against target applications by sending crafted HTTP requests, analyzing server responses, identifying insecure configurations, and detecting vulnerabilities based on response behavior.

The scanner focuses on automating the detection of common web application vulnerabilities while maintaining a modular architecture that allows new vulnerability modules to be added with minimal effort.

---

# Overview

Modern web applications expose numerous attack surfaces including user inputs, authentication mechanisms, APIs, cookies, headers, and server configurations. Security testing each component manually can be repetitive and time-consuming.

This project automates the discovery process by crawling the application, collecting endpoints, analyzing request/response patterns, and executing vulnerability-specific tests against discovered resources.

Each vulnerability module operates independently, making the scanner highly scalable and easy to maintain. The architecture supports future integration of additional vulnerability checks, reporting engines, and automated remediation suggestions.

---

# Requirements & Usage
```
pip install requests beautifulsoup4
python3 vuln_scanner.py https://your-target.com --i-have-authorization
```
# Objectives

- Automate web application security assessments
- Detect common OWASP Top 10 vulnerabilities
- Reduce repetitive manual testing
- Provide structured vulnerability reports
- Support modular vulnerability detection
- Enable future expansion with custom security modules
- Improve secure development awareness
- Assist developers during secure SDLC
- Serve as an educational penetration testing framework

---

# Key Features

## Intelligent Website Crawling

The scanner automatically discovers available pages, forms, endpoints, parameters, and resources throughout the target application. Internal links are recursively explored to maximize application coverage before vulnerability assessment begins.

---

## Endpoint Enumeration

Collected URLs are categorized and analyzed based on:

- Query parameters
- HTTP methods
- Forms
- Login pages
- File upload locations
- API endpoints
- Hidden resources
- Static assets

This allows targeted testing rather than random payload injection.

---

## HTTP Request Analysis

Every request and response is analyzed to extract useful information including:

- Response codes
- Server headers
- Security headers
- Redirect chains
- Cookies
- Technologies used
- Content type
- Session information
- Response timing
- Authentication state

---

## Vulnerability Detection Engine

The scanner performs active security testing using dedicated modules for each vulnerability category. Each module is isolated from others, allowing independent updates and maintenance.

The detection engine analyzes:

- HTTP responses
- Error messages
- Reflection points
- Parameter behavior
- Server configurations
- Authentication mechanisms
- Cookie properties
- Header values
- Response differences

---

## Automated Reporting

After completing the assessment, findings are consolidated into a structured report containing vulnerability information, affected endpoints, severity classifications, technical descriptions, and remediation guidance.

Reports are designed to assist both developers and security professionals during remediation.

---

# Vulnerabilities Covered

The scanner is designed to detect common vulnerabilities including:

- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Server-Side Request Forgery (SSRF)
- Local File Inclusion (LFI)
- Remote File Inclusion (RFI)
- Command Injection
- Directory Traversal
- Open Redirect
- XML External Entity (XXE)
- Insecure Direct Object References (IDOR)
- Authentication Weaknesses
- Session Management Issues
- Missing Security Headers
- Cookie Security Misconfiguration
- Information Disclosure
- Sensitive Data Exposure
- Weak HTTP Methods
- Clickjacking
- Directory Listing
- Backup File Exposure
- Debug Endpoint Exposure
- Default Credentials Detection
- Misconfigured CORS Policies

---

# OWASP Top 10 Alignment

The scanner is designed with the OWASP Top 10 as a primary reference, covering categories such as:

- Broken Access Control
- Cryptographic Failures
- Injection
- Insecure Design
- Security Misconfiguration
- Vulnerable Components
- Identification and Authentication Failures
- Software and Data Integrity Failures
- Security Logging and Monitoring
- Server-Side Request Forgery (SSRF)

---

# Scanner Workflow

The assessment process follows multiple stages:

1. Target Validation
2. Host Identification
3. Website Crawling
4. Endpoint Discovery
5. Parameter Collection
6. Technology Fingerprinting
7. Vulnerability Scanning
8. Security Header Analysis
9. Session Analysis
10. Report Generation

This workflow ensures systematic and comprehensive security testing.

---

# Modular Architecture

The project follows a modular design where each component is responsible for a single task.

Typical modules include:

- Crawler
- HTTP Engine
- URL Manager
- Payload Generator
- Vulnerability Modules
- Authentication Handler
- Cookie Analyzer
- Header Analyzer
- Report Generator
- Logging Engine
- Configuration Manager

This separation simplifies maintenance and enables future feature expansion.

---

# Security Analysis

During scanning, the engine evaluates multiple security aspects including:

- Input validation
- Parameter handling
- Request filtering
- Error handling
- Session protection
- Authentication mechanisms
- Authorization controls
- Server fingerprinting
- Cookie configuration
- HTTP header security
- Redirect behavior
- File handling
- API security

---

# Reporting

Generated reports are intended to provide clear and actionable security insights. Each detected issue typically includes:

- Vulnerability name
- Severity level
- Affected endpoint
- Technical description
- Potential impact
- Evidence collected
- Recommended mitigation

The reporting structure is designed to support both security auditing and remediation workflows.

---

# Extensibility

The scanner has been designed with extensibility in mind. New capabilities can be integrated without modifying the existing core architecture. Future enhancements may include:

- Additional OWASP vulnerability modules
- API security testing
- GraphQL assessment
- JWT security analysis
- OAuth testing
- Subdomain enumeration
- Cloud configuration analysis
- Container security checks
- CI/CD pipeline integration
- Continuous security monitoring
- Plugin-based architecture
- Dashboard and analytics
- Risk scoring engine
- AI-assisted vulnerability prioritization

---

# Educational Purpose

This project serves as both a practical security assessment framework and an educational resource for understanding web application security. It demonstrates how automated vulnerability scanners identify common weaknesses while encouraging responsible security testing practices.

The scanner is intended for authorized security assessments, learning environments, Capture The Flag (CTF) challenges, and defensive security research.

---

# Disclaimer

This project is intended exclusively for educational purposes, security research, and authorized penetration testing. Users are responsible for ensuring they have explicit permission before scanning any target systems. Unauthorized security testing against systems you do not own or have permission to assess may violate applicable laws and regulations.
