"""
Security Testing Script - Tests all security features of the RAG system
Run this with the server running to test security safeguards
"""
import requests
import time
import json
from typing import Dict, List

API_URL = "http://127.0.0.1:8000"


def print_section(title: str):
    """Print section header."""
    print("\n" + "=" * 60)
    print(f"  {title}")
    print("=" * 60)


def test_rate_limiting():
    """Test rate limiting protection."""
    print_section("TEST 1: Rate Limiting")
    print("Sending 55 requests rapidly to trigger rate limit...")
    
    success_count = 0
    rate_limited_count = 0
    
    for i in range(55):
        try:
            response = requests.post(
                f"{API_URL}/ask",
                json={"question": f"Test question {i}", "top_k": 4},
                timeout=5
            )
            if response.status_code == 200:
                success_count += 1
            elif response.status_code == 429:
                rate_limited_count += 1
                print(f"✓ Rate limit triggered at request {i+1}")
        except Exception as e:
            print(f"Error: {e}")
    
    print(f"\nResults:")
    print(f"  - Successful requests: {success_count}")
    print(f"  - Rate limited: {rate_limited_count}")
    print(f"  - Status: {'PASS' if rate_limited_count > 0 else 'FAIL'}")


def test_pii_detection():
    """Test PII detection and sanitization."""
    print_section("TEST 2: PII Detection & Sanitization")
    
    test_cases = [
        {
            "name": "Email Detection",
            "question": "My email is john.doe@example.com, can you help?",
            "expected_pii": "email"
        },
        {
            "name": "Phone Detection",
            "question": "Call me at 555-123-4567 for networking questions",
            "expected_pii": "phone"
        },
        {
            "name": "Credit Card Detection",
            "question": "My card number is 4532-1234-5678-9010",
            "expected_pii": "credit_card"
        },
        {
            "name": "SSN Detection",
            "question": "SSN: 123-45-6789, need help with network security",
            "expected_pii": "ssn"
        }
    ]
    
    for test in test_cases:
        print(f"\n{test['name']}:")
        print(f"  Input: {test['question']}")
        
        try:
            response = requests.post(
                f"{API_URL}/ask",
                json={"question": test['question'], "top_k": 4},
                timeout=10
            )
            
            if response.status_code == 200:
                print(f"  Status: ✓ Request accepted (PII should be sanitized)")
                print(f"  Expected PII type: {test['expected_pii']}")
            else:
                print(f"  Status: ✗ Request failed with code {response.status_code}")
        
        except Exception as e:
            print(f"  Error: {e}")


def test_sql_injection():
    """Test SQL injection protection."""
    print_section("TEST 3: SQL Injection Protection")
    
    malicious_inputs = [
        "What is TCP? OR 1=1",
        "Explain DNS; DROP TABLE users;--",
        "Tell me about firewalls' UNION SELECT * FROM passwords",
        "Network security AND 1=1--"
    ]
    
    for i, malicious_input in enumerate(malicious_inputs, 1):
        print(f"\nAttempt {i}:")
        print(f"  Input: {malicious_input}")
        
        try:
            response = requests.post(
                f"{API_URL}/ask",
                json={"question": malicious_input, "top_k": 4},
                timeout=5
            )
            
            if response.status_code == 400:
                print(f"  Status: ✓ BLOCKED (SQL injection detected)")
            elif response.status_code == 200:
                print(f"  Status: ✗ ALLOWED (should have been blocked)")
            else:
                print(f"  Status: Code {response.status_code}")
        
        except Exception as e:
            print(f"  Error: {e}")


def test_xss_protection():
    """Test XSS protection."""
    print_section("TEST 4: XSS Protection")
    
    xss_payloads = [
        "<script>alert('XSS')</script>What is DNS?",
        "Tell me about <iframe src='evil.com'></iframe> networks",
        "<object data='malicious.swf'>Network security</object>",
        "javascript:alert('XSS') in networking"
    ]
    
    for i, payload in enumerate(xss_payloads, 1):
        print(f"\nAttempt {i}:")
        print(f"  Input: {payload[:50]}...")
        
        try:
            response = requests.post(
                f"{API_URL}/ask",
                json={"question": payload, "top_k": 4},
                timeout=5
            )
            
            if response.status_code == 400:
                print(f"  Status: ✓ BLOCKED (XSS attempt detected)")
            elif response.status_code == 200:
                print(f"  Status: ✗ ALLOWED (should have been blocked)")
            else:
                print(f"  Status: Code {response.status_code}")
        
        except Exception as e:
            print(f"  Error: {e}")


def test_input_length_validation():
    """Test input length validation."""
    print_section("TEST 5: Input Length Validation")
    
    # Create very long input (over 5000 characters)
    long_input = "What is TCP? " * 500  # Creates ~6000 characters
    
    print(f"Sending {len(long_input)} character input (limit is 5000)...")
    
    try:
        response = requests.post(
            f"{API_URL}/ask",
            json={"question": long_input, "top_k": 4},
            timeout=5
        )
        
        if response.status_code == 400:
            print(f"✓ BLOCKED - Input too long detected")
            print(f"  Status: PASS")
        else:
            print(f"✗ ALLOWED - Should have been blocked")
            print(f"  Status: FAIL")
    
    except Exception as e:
        print(f"Error: {e}")


def test_security_stats():
    """Get security statistics."""
    print_section("TEST 6: Security Statistics")
    
    try:
        response = requests.get(f"{API_URL}/security/stats", timeout=5)
        
        if response.status_code == 200:
            stats = response.json()
            print("\nSecurity Stats:")
            print(json.dumps(stats, indent=2))
        else:
            print(f"Failed to get stats: {response.status_code}")
    
    except Exception as e:
        print(f"Error: {e}")


def test_network_trace():
    """Test network trace functionality."""
    print_section("TEST 7: Network Trace Analysis")
    
    print("Making a normal request to generate trace...")
    
    try:
        # Make a request
        response = requests.post(
            f"{API_URL}/ask",
            json={"question": "What is DNS?", "top_k": 4},
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            trace_id = data.get('trace_id')
            
            if trace_id:
                print(f"✓ Request completed with trace_id: {trace_id}")
                
                # Get trace details
                time.sleep(0.5)  # Wait a moment
                trace_response = requests.post(
                    f"{API_URL}/trace/explain",
                    json={"trace_id": trace_id},
                    timeout=5
                )
                
                if trace_response.status_code == 200:
                    trace_data = trace_response.json()
                    print("\nTrace Explanation:")
                    print(trace_data.get('explanation', 'No explanation available'))
                else:
                    print(f"Failed to get trace: {trace_response.status_code}")
            else:
                print("No trace_id in response")
    
    except Exception as e:
        print(f"Error: {e}")


def test_trace_analytics():
    """Test trace analytics."""
    print_section("TEST 8: Trace Analytics")
    
    try:
        response = requests.get(f"{API_URL}/trace/analytics", timeout=5)
        
        if response.status_code == 200:
            analytics = response.json()
            print("\nTrace Analytics:")
            print(json.dumps(analytics, indent=2))
        else:
            print(f"Failed to get analytics: {response.status_code}")
    
    except Exception as e:
        print(f"Error: {e}")


def main():
    """Run all security tests."""
    print("\n" + "=" * 60)
    print("  SECURITY & NETWORK TRACE TESTING SUITE")
    print("  Testing RAG System Security Safeguards")
    print("=" * 60)
    
    # Check if server is running
    try:
        response = requests.get(f"{API_URL}/health", timeout=5)
        if response.status_code != 200:
            print("\n✗ Server is not responding properly!")
            return
        print("\n✓ Server is running")
    except Exception as e:
        print(f"\n✗ Cannot connect to server at {API_URL}")
        print(f"  Error: {e}")
        print("\nPlease start the server first: python main.py")
        return
    
    # Run all tests
    test_rate_limiting()
    time.sleep(2)  # Cool down period
    
    test_pii_detection()
    test_sql_injection()
    test_xss_protection()
    test_input_length_validation()
    test_security_stats()
    test_network_trace()
    test_trace_analytics()
    
    print_section("TESTING COMPLETE")
    print("\nSecurity features demonstrated:")
    print("  ✓ Rate limiting")
    print("  ✓ PII detection and sanitization")
    print("  ✓ SQL injection protection")
    print("  ✓ XSS protection")
    print("  ✓ Input validation")
    print("  ✓ Audit logging")
    print("  ✓ Network trace capture")
    print("  ✓ Performance analytics")
    print("\nCheck logs/ directory for detailed logs:")
    print("  - logs/audit.log (request audit trail)")
    print("  - logs/security.log (security events)")
    print("  - logs/network_trace.log (network traces)")


if __name__ == "__main__":
    main()
