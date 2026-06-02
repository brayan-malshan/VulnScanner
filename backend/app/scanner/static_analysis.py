from androguard.misc import AnalyzeAPK
import re
import sys
import json

WEAK_CRYPTO_PATTERNS = [
    (r'MessageDigest\.getInstance\("MD5"\)', 'Weak MD5 Hash', 'High'),
    (r'MessageDigest\.getInstance\("SHA-1"\)', 'Weak SHA1 Hash', 'Medium'),
    (r'Cipher\.getInstance\("AES/ECB', 'Insecure AES-ECB Mode', 'High'),
    (r'DES', 'Weak DES Encryption', 'High'),
]

INSECURE_WEBVIEW_PATTERNS = [
    (r'setJavaScriptEnabled\(true\)', 'JavaScript Enabled in WebView', 'Medium'),
    (r'addJavascriptInterface', 'JavaScript Interface Exposed', 'High'),
    (r'setAllowFileAccess\(true\)', 'File Access Enabled in WebView', 'Medium'),
]

SECRET_PATTERNS = [
    (r'(?i)(api_key|apikey|api-key)\s*=\s*["\'][^"\']{10,}["\']', 'Hardcoded API Key', 'Critical'),
    (r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']', 'Hardcoded Password', 'Critical'),
    (r'(?i)(secret|token|auth)\s*=\s*["\'][^"\']{10,}["\']', 'Hardcoded Secret Token', 'Critical'),
    (r'AKIA[0-9A-Z]{16}', 'AWS Access Key', 'Critical'),
]

def check_manifest(apk):
    findings = []
    
    if apk.get_attribute_value('application', 'debuggable') == 'true':
        findings.append({
            'title': 'Debuggable Mode Enabled',
            'severity': 'Medium',
            'category': 'Manifest',
            'evidence': 'android:debuggable="true" in AndroidManifest.xml',
            'file_location': 'AndroidManifest.xml'
        })
    
    if apk.get_attribute_value('application', 'allowBackup') == 'true':
        findings.append({
            'title': 'Application Backup Enabled',
            'severity': 'Medium',
            'category': 'Manifest',
            'evidence': 'android:allowBackup="true" in AndroidManifest.xml',
            'file_location': 'AndroidManifest.xml'
        })
    
    for activity in apk.get_activities():
        if apk.get_attribute_value('activity', 'exported', activity) == 'true':
            findings.append({
                'title': f'Exported Activity: {activity}',
                'severity': 'High',
                'category': 'Components',
                'evidence': f'android:exported="true" on {activity}',
                'file_location': 'AndroidManifest.xml'
            })
    
    return findings

def check_crypto(source, class_name):
    findings = []
    for pattern, title, severity in WEAK_CRYPTO_PATTERNS:
        if re.search(pattern, source):
            findings.append({
                'title': title,
                'severity': severity,
                'category': 'Cryptography',
                'evidence': f'Pattern {pattern} found in {class_name}',
                'file_location': class_name
            })
    return findings

def check_webview(source, class_name):
    findings = []
    for pattern, title, severity in INSECURE_WEBVIEW_PATTERNS:
        if re.search(pattern, source):
            findings.append({
                'title': title,
                'severity': severity,
                'category': 'WebView',
                'evidence': f'{pattern} found in {class_name}',
                'file_location': class_name
            })
    return findings

def check_secrets(source, class_name):
    findings = []
    for pattern, title, severity in SECRET_PATTERNS:
        matches = re.findall(pattern, source)
        if matches:
            findings.append({
                'title': title,
                'severity': severity,
                'category': 'Secrets',
                'evidence': f'Secret pattern found in {class_name}',
                'file_location': class_name
            })
    return findings

def run_static_analysis(apk_path):
    findings = []
    print(f"[*] Analyzing APK: {apk_path}...")
    try:
        a, d, dx = AnalyzeAPK(apk_path)
        
        print(f"[*] App Package: {a.get_package()}")
        print("[*] Checking Manifest...")
        findings += check_manifest(a)
        
        print("[*] Decompiling and checking Source Code (this may take a minute)...")
        for dex in d:
            for cls in dex.get_classes():
                class_name = cls.get_name()
                for method in cls.get_methods():
                    source = method.get_source()
                    if source:
                        findings += check_crypto(source, class_name)
                        findings += check_webview(source, class_name)
                        findings += check_secrets(source, class_name)
                        
        return findings
    except Exception as e:
        print(f"[!] Error analyzing APK: {e}")
        return []

# Local Testing Block
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python static_analysis.py <path_to_apk>")
        sys.exit(1)
        
    apk_file = sys.argv[1]
    results = run_static_analysis(apk_file)
    
    print("\n" + "="*50)
    print("SCAN RESULTS")
    print("="*50)
    print(json.dumps(results, indent=2))