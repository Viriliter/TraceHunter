"""
Test the new whitelist API endpoints to verify SHA256 hash calculation
"""
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

def test_whitelist_endpoint():
    """Test adding process via API endpoint"""
    import requests

    # Test process
    test_process_path = r"C:\Windows\System32\notepad.exe"

    print(f"\n{'='*70}")
    print(f"Testing Whitelist API Endpoint")
    print(f"{'='*70}\n")

    print(f"📁 Test Process: {test_process_path}")

    # Add process via API
    print(f"\n🔄 Adding process via API...")
    try:
        response = requests.post(
            "http://localhost:4100/api/whitelist/process",
            json={"path": test_process_path},
            timeout=10
        )

        print(f"Status Code: {response.status_code}")
        result = response.json()

        if result.get("success"):
            print(f"✅ Process added successfully!")
            process_data = result.get("process", {})
            print(f"\n📋 Process Details:")
            print(f"  Name:      {process_data.get('name')}")
            print(f"  Path:      {process_data.get('path')}")
            print(f"  SHA256:    {process_data.get('sha256')}")
            print(f"  Is Signed: {process_data.get('is_signed')}")
            print(f"  Signer:    {process_data.get('signer')}")
            print(f"  Has Hash:  {process_data.get('has_hash')}")

            if not process_data.get('sha256'):
                print(f"\n❌ ERROR: No SHA256 hash in response!")
                return False

            print(f"\n✅ SHA256 hash present in response!")

            # Clean up - remove process
            print(f"\n🧹 Cleaning up...")
            process_name = Path(test_process_path).name
            delete_response = requests.delete(
                f"http://localhost:4100/api/whitelist/process/{process_name}",
                timeout=10
            )

            if delete_response.json().get("success"):
                print(f"✅ Cleanup complete!")

            return True
        else:
            print(f"❌ Failed: {result.get('error')}")
            return False

    except requests.exceptions.ConnectionError:
        print(f"\n❌ ERROR: Could not connect to backend server!")
        print(f"Please make sure the backend is running on http://localhost:4100")
        return False
    except Exception as e:
        print(f"\n❌ ERROR: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    try:
        success = test_whitelist_endpoint()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n❌ TEST FAILED: {e}")
        sys.exit(1)

