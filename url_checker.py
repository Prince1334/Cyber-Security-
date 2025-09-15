import requests
from bs4 import BeautifulSoup
import re
import socket
import whois
from datetime import datetime
import ssl
import urllib.parse


def analyze_url(url):
    """
    Analyzes a URL for potential phishing indicators.

    Args:
        url (str): The URL to analyze.

    Returns:
        dict: A dictionary containing analysis results.
    """

    analysis = {}

    try:
        # 1. URL Structure and Domain Analysis
        analysis['url'] = url
        parsed_url = urllib.parse.urlparse(url)
        analysis['domain'] = parsed_url.netloc
        analysis['path'] = parsed_url.path
        analysis['query'] = parsed_url.query

        # Check for IP address in domain (often used in phishing)
        analysis['ip_in_domain'] = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", analysis['domain']))

        # Check for URL shortening services
        shortening_services = ["bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "is.gd", "buff.ly"]
        analysis['url_shortened'] = any(service in analysis['domain'] for service in shortening_services)

        # Check for suspicious characters in the domain (e.g., hyphen followed by a common word)
        analysis['suspicious_chars'] = bool(re.search(r"-\b(login|signin|bank|account|verify|update)\b", analysis['domain'], re.IGNORECASE))

        # 2. WHOIS Information
        try:
            whois_info = whois.whois(analysis['domain'])
            analysis['whois_available'] = True
            analysis['domain_age'] = (datetime.now().date() - whois_info.creation_date[0].date()).days if isinstance(whois_info.creation_date, list) else (datetime.now().date() - whois_info.creation_date.date()).days if whois_info.creation_date else None
            analysis['whois_redacted'] = any("REDACTED FOR PRIVACY" in str(value) for key, value in whois_info.items())

        except Exception as e:
            analysis['whois_available'] = False
            analysis['whois_error'] = str(e)
            analysis['domain_age'] = None
            analysis['whois_redacted'] = False

        # 3. Website Content Analysis
        try:
            response = requests.get(url, timeout=5)
            response.raise_for_status()  # Raise HTTPError for bad responses (4xx or 5xx)
            analysis['status_code'] = response.status_code

            soup = BeautifulSoup(response.content, 'html.parser')

            # Check for presence of login forms
            analysis['login_form'] = bool(soup.find('form', {'action': re.compile(r'login|signin', re.IGNORECASE)}))

            # Check for requests to external domains (especially for sensitive data)
            external_links = [link.get('href') for link in soup.find_all('a', href=True) if urllib.parse.urlparse(link.get('href')).netloc != analysis['domain']]
            analysis['external_links'] = external_links
            analysis['external_sensitive_data'] = any(re.search(r"login|signin|password|account|bank", link, re.IGNORECASE) for link in external_links)

            # Check for obfuscated JavaScript (often used to hide malicious code)
            script_tags = soup.find_all('script')
            analysis['obfuscated_js'] = any(len(script.text) > 500 and len(set(script.text)) < len(script.text) * 0.7 for script in script_tags if script.text) #Heuristic: Long script with low character diversity

        except requests.exceptions.RequestException as e:
            analysis['website_error'] = str(e)
            analysis['status_code'] = None
            analysis['login_form'] = False
            analysis['external_links'] = []
            analysis['external_sensitive_data'] = False
            analysis['obfuscated_js'] = False

        # 4. Security Features
        try:
            # Check for HTTPS
            analysis['https'] = parsed_url.scheme == 'https'

            # Check for SSL certificate validity
            if analysis['https']:
                context = ssl.create_default_context()
                with socket.create_connection((analysis['domain'], 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=analysis['domain']) as ssock:
                        ssl_info = ssock.getpeercert()
                        not_after = datetime.strptime(ssl_info['notAfter'], "%b %d %H:%M:%S %Y %Z")
                        analysis['ssl_valid'] = not_after > datetime.now()
                        analysis['ssl_expiry'] = not_after.isoformat()
            else:
                analysis['ssl_valid'] = False
                analysis['ssl_expiry'] = None

        except Exception as e:
            analysis['ssl_error'] = str(e)
            analysis['https'] = False
            analysis['ssl_valid'] = False
            analysis['ssl_expiry'] = None

    except Exception as e:
        analysis['error'] = str(e)
        return analysis  # Return even if a major error occurs

    return analysis


def print_analysis(analysis):
    """
    Prints the analysis results in a user-friendly format.

    Args:
        analysis (dict): The analysis dictionary returned by analyze_url().
    """

    print("\n--- Phishing Website Analysis ---")
    if 'error' in analysis:
        print(f"Error during analysis: {analysis['error']}")
        return

    print(f"URL: {analysis['url']}")
    print(f"Domain: {analysis['domain']}")

    print("\n--- URL & Domain Analysis ---")
    print(f"IP Address in Domain: {analysis['ip_in_domain']}")
    print(f"URL Shortened: {analysis['url_shortened']}")
    print(f"Suspicious Characters in Domain: {analysis['suspicious_chars']}")

    print("\n--- WHOIS Information ---")
    if analysis['whois_available']:
        print(f"Domain Age: {analysis['domain_age']} days" if analysis['domain_age'] is not None else "Domain age unavailable")
        print(f"WHOIS Information Redacted: {analysis['whois_redacted']}")
    else:
        print(f"WHOIS Information Unavailable: {analysis['whois_error']}")

    print("\n--- Website Content Analysis ---")
    if analysis['status_code']:
        print(f"HTTP Status Code: {analysis['status_code']}")
        print(f"Login Form Present: {analysis['login_form']}")
        print(f"External Links: {analysis['external_links']}")
        print(f"External Links to Sensitive Data: {analysis['external_sensitive_data']}")
        print(f"Obfuscated JavaScript: {analysis['obfuscated_js']}")
    else:
        print(f"Website Error: {analysis['website_error']}")

    print("\n--- Security Features ---")
    print(f"HTTPS: {analysis['https']}")
    if analysis['https']:
        print(f"SSL Certificate Valid: {analysis['ssl_valid']}")
        if analysis['ssl_valid']:
            print(f"SSL Certificate Expiry: {analysis['ssl_expiry']}")
        else:
            print(f"SSL Error: {analysis.get('ssl_error', 'No specific error')}") # Use .get() to avoid KeyError
    else:
        print(f"SSL Error: {analysis.get('ssl_error', 'No specific error')}") # Use .get() to avoid KeyError


def main():
    """
    Main function to get user input and perform the analysis.
    """
    url = input("Enter the URL to analyze: ")
    analysis = analyze_url(url)
    print_analysis(analysis)


if __name__ == "__main__":
    main()
