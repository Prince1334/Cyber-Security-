
import socket
import threading

# Lock for thread-safe printing
print_lock = threading.Lock()

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)  # Timeout for response
        result = sock.connect_ex((ip, port))
        if result == 0:
            with print_lock:
                print(f"[+] Port {port} is OPEN")
        sock.close()
    except Exception as e:
        pass

def main():
    target = input("Enter target IP address or domain: ").strip()
    max_port = input("Enter the highest port number to scan (e.g., 1000): ").strip()

    try:
        max_port = int(max_port)
    except ValueError:
        print("[!] Invalid port range input. Please enter a number.")
        return

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("[!] Invalid domain name.")
        return

    print(f"[*] Scanning {ip} from port 1 to {max_port}...")

    threads = []

    for port in range(1, max_port + 1):
        t = threading.Thread(target=scan_port, args=(ip, port))
        threads.append(t)
        t.start()

    for thread in threads:
        thread.join()

    print("[*] Scan completed.")

if __name__ == "__main__":
    main()
