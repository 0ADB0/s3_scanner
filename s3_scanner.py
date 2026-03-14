import boto3
import json
from botocore.exceptions import ClientError, NoCredentialsError, BotoCoreError

# Terminal colors for reporting
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
CYAN = '\033[96m'
MAGENTA = '\033[95m'
RESET = '\033[0m'

class S3Scanner:
    def __init__(self):
        """
        Initializes the 'ECU' engine for AWS API interactions.
        """
        self.s3_client = boto3.client('s3')

    def scan_buckets(self):
        """The main 'motor' that enumerates all buckets."""
        print(f"{CYAN}[*] Initializing Advanced Cloud Recon: Scanning AWS S3 Buckets...{RESET}\n")
        
        try:
            response = self.s3_client.list_buckets()
            buckets = response.get('Buckets') or []

            if not buckets:
                print(f"{YELLOW}[!] No S3 buckets found in this AWS account.{RESET}")
                return

            print(f"[*] Total Buckets Found: {len(buckets)}\n")

            for bucket in buckets:
                bucket_name = bucket['Name']
                print(f"--- {CYAN}BUCKET: {bucket_name}{RESET} ---")
                
                # Run the advanced security checks
                self._check_encryption(bucket_name)
                self._check_public_access_block(bucket_name)
                self._check_acl(bucket_name)
                self._check_policy(bucket_name)
                self._scan_for_secrets_paginated(bucket_name)
                
                print("-" * 50)

        except (NoCredentialsError, BotoCoreError):
            print(f"{RED}[!] CRITICAL: AWS credentials not configured. Run 'aws configure' first.{RESET}")
        except ClientError as e:
            print(f"{RED}[!] API Connection Error: {e}{RESET}")

    def _check_encryption(self, bucket_name):
        try:
            enc = self.s3_client.get_bucket_encryption(Bucket=bucket_name)
            rules = enc['ServerSideEncryptionConfiguration']['Rules']
            print(f"{GREEN}[+] Encryption: ENABLED ({rules[0]['ApplyServerSideEncryptionByDefault']['SSEAlgorithm']}){RESET}")
        except ClientError as e:
            if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                print(f"{RED}[-] Encryption: DISABLED (Data is stored in plaintext!){RESET}")
            else:
                print(f"{YELLOW}[*] Encryption: Access Denied.{RESET}")

    def _check_public_access_block(self, bucket_name):
        try:
            pab = self.s3_client.get_public_access_block(Bucket=bucket_name)
            config = pab['PublicAccessBlockConfiguration']
            if config.get('BlockPublicAcls') and config.get('BlockPublicPolicy'):
                print(f"{GREEN}[+] Public Access Block: ACTIVE (Secure){RESET}")
            else:
                print(f"{YELLOW}[-] Public Access Block: PARTIALLY OPEN{RESET}")
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                print(f"{RED}[CRITICAL] Public Access Block: NOT CONFIGURED!{RESET}")
            else:
                print(f"{YELLOW}[*] Public Access Block: Access Denied.{RESET}")

    def _check_acl(self, bucket_name):
        try:
            acl = self.s3_client.get_bucket_acl(Bucket=bucket_name)
            for grant in acl.get('Grants', []):
                grantee = grant.get('Grantee', {})
                uri = grantee.get('URI', '')
                if 'AllUsers' in uri or 'AuthenticatedUsers' in uri:
                    print(f"{RED}[CRITICAL] ACL Exposure: Bucket is PUBLICLY READABLE via ACL!{RESET}")
                    return
            print(f"{GREEN}[+] ACL Security: Private (No Global Grants){RESET}")
        except ClientError:
            print(f"{YELLOW}[*] ACL Security: Access Denied.{RESET}")

    def _check_policy(self, bucket_name):
        try:
            policy_obj = self.s3_client.get_bucket_policy(Bucket=bucket_name)
            policy = json.loads(policy_obj['Policy'])
            statements = policy.get('Statement', [])
            if isinstance(statements, dict): statements = [statements]
            
            for statement in statements:
                if statement.get('Effect') == 'Allow':
                    principal = statement.get('Principal', '')
                    if principal == '*' or (isinstance(principal, dict) and principal.get('AWS') == '*'):
                        print(f"{RED}[CRITICAL] Policy Exposure: Bucket Policy allows PUBLIC ACCESS!{RESET}")
                        return
            print(f"{GREEN}[+] Policy Security: Secure (No Public Wildcards){RESET}")
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchBucketPolicy':
                print(f"{GREEN}[+] Policy Security: No Custom Policy (Relies on IAM/ACL){RESET}")
            else:
                print(f"{YELLOW}[*] Policy Security: Access Denied.{RESET}")

    def _scan_for_secrets_paginated(self, bucket_name):
        try:
            paginator = self.s3_client.get_paginator('list_objects')
            pages = paginator.paginate(Bucket=bucket_name)
            
            sensitive_keywords = ['.env', '.pem', '.key', 'config', 'credentials', '.bak', '.sql']
            found_secrets = []
            total_objects = 0
            
            for page in pages:
                if 'Contents' in page:
                    for obj in page['Contents']:
                        total_objects += 1
                        file_name = obj.get('Key', '') 
                        
                        if any(keyword in file_name.lower() for keyword in sensitive_keywords):
                            found_secrets.append(file_name)
            
            if total_objects == 0:
                print(f"{YELLOW}[*] Contents: Bucket is empty.{RESET}")
            elif found_secrets:
                print(f"{MAGENTA}[CRITICAL] SENSITIVE DATA EXPOSURE DETECTED (Out of {total_objects} items):{RESET}\n    -> {', '.join(found_secrets[:5])}")
                if len(found_secrets) > 5: print(f"    -> ...and {len(found_secrets) - 5} more.")
            else:
                print(f"{GREEN}[+] Contents: Scanned {total_objects} items. No obvious sensitive files found.{RESET}")
                
        except ClientError:
             print(f"{YELLOW}[-] Contents: Access Denied to list objects.{RESET}")

if __name__ == "__main__":
    scanner = S3Scanner()
    scanner.scan_buckets()