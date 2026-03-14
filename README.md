## Description

This script is an advanced, high-speed "Cloud Reconnaissance" (Recon) and Cloud Security Posture Management (CSPM) tool. Its purpose is to perform a deep-dive "S3 Misconfiguration & Exposure Assessment" by enumerating storage buckets within an AWS account and auditing their foundational security layers.

While the previous iteration only checked for basic public access blocks, this advanced tool parses Bucket Policies, scans Access Control Lists (ACLs), verifies at-rest Encryption, and uses AWS API Pagination to hunt for leaked sensitive files (like `.env`, `.pem`, or `.sql`) across buckets containing tens of thousands of objects.

## A Note on My Learning Process 

This is a major evolution in my Cloud Security journey, built using my "Protocol v3.0" (The Engineer's Gauntlet) learning model, mapping directly to the advanced concepts of the AWS SAA-C03 and SCS-C03 certifications.

The method (implemented in this code) introduces **Pagination**. I configured the `s3_client` "ECU" to use a `paginator` object. This acts as the "şanzıman" (transmission), allowing the script to automatically shift gears, request the next `ContinuationToken`, and seamlessly iterate through millions of objects without crashing memory. 

Furthermore, handling raw JSON structures for IAM Bucket Policies required building a sophisticated "Sonar" to accurately parse nested dictionaries and detect the dreaded `Principal: "*"` misconfiguration. This was the ultimate(Debug) lesson in Cloud Identity structures.

## Core Features 

* **API Pagination (`get_paginator`):** Bypasses the 1000-object API limit, allowing the tool to thoroughly scan massive enterprise buckets without dropping data.
* **Deep Exposure Detection (Policy & ACL Scanning):** Does not just rely on the Public Access Block. It actively downloads and parses the JSON Bucket Policy and XML-based ACLs to find explicitly granted public permissions (`AllUsers` or `*`).
* **Defensive API Interactions:** Implements robust "Sonar" techniques by lazy-loading AWS credentials and correctly handling deferred `NoCredentialsError` exceptions upon the first API call (preventing silent crashes).
* **Advanced Secret "Hunter" Logic:** Shifts from basic file extension matching to substring detection (`in` keyword vs `endswith`) to catch improperly named secrets like `aws_production_credentials_backup.txt`.
* **Zero Silent Failures:** Explicitly logs `AccessDenied` exceptions during security checks, providing SOC analysts with precise visibility into IAM restriction boundaries rather than silently swallowing API errors.

## How to Use

1.  **Prerequisites:** This tool requires the `boto3` library and the AWS CLI installed on your system.
    ```bash
    pip install boto3
    ```

2.  **Configure Credentials:** You must provide the "ECU" with valid AWS credentials. Run the following command and input your IAM Access Key and Secret Key:
    ```bash
    aws configure
    ```

3.  **Run the Script:**
    ```bash
    python s3_scanner.py
    ```

## Example Usage and Output

*(Testing against a sample AWS environment)*
```text
[*] Initializing Advanced Cloud Recon: Scanning AWS S3 Buckets...

[*] Total Buckets Found: 2

--- BUCKET: company-production-assets ---
[+] Encryption: ENABLED (AES256)
[+] Public Access Block: ACTIVE (Secure)
[+] ACL Security: Private (No Global Grants)
[+] Policy Security: Secure (No Public Wildcards)
[+] Contents: Scanned 4500 items. No obvious sensitive files found.
--------------------------------------------------
--- BUCKET: dev-team-backup-temp ---
[-] Encryption: DISABLED (Data is stored in plaintext!)
[CRITICAL] Public Access Block: NOT CONFIGURED!
[CRITICAL] ACL Exposure: Bucket is PUBLICLY READABLE via ACL!
[CRITICAL] Policy Exposure: Bucket Policy allows PUBLIC ACCESS!
[CRITICAL] SENSITIVE DATA EXPOSURE DETECTED (Out of 12050 items):
    -> prod_db.sql, api_keys.env, server_root.pem
--------------------------------------------------
Disclaimer
⚠️ FOR EDUCATIONAL AND AUTHORIZED USE ONLY. ⚠️

This tool performs deep "Active Reconnaissance" against AWS cloud environments. It should NEVER be used on any AWS account or system without explicit, written permission from the owner. Unauthorized scanning is illegal and unethical.