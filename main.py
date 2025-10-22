import sys
import os
from scanner_tool.owasp_checker import run_owasp_scan

def main():
    """
    Main function to run the OWASP scanner.
    It expects a target path (directory) as a command-line argument.
    """
    print("--- Python OWASP Top 10 Static Scanner ---")

    # Use the current directory as the default target path
    if len(sys.argv) > 1:
        target_path = sys.argv[1]
    else:
        target_path = os.getcwd()
        print(f"No target path provided. Scanning current directory: {target_path}")

    # Validate path exists
    if not os.path.isdir(target_path):
        print(f"Error: Target path '{target_path}' is not a valid directory.")
        sys.exit(1)

    # Run the scan
    status, summary = run_owasp_scan(target_path)

    print("\n" + "="*50)
    print("FINAL SCAN REPORT")
    print("="*50 + "\n")
    print(summary)
    print("\n" + "="*50)
    print(f"Overall Status: {status}")
    print("="*50)

if __name__ == '__main__':
    # Add scanner_tool directory to path to allow import
    sys.path.append(os.path.join(os.path.dirname(__file__), 'scanner_tool'))
    main()
