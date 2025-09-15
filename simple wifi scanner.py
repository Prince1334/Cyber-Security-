from scapy.all import * # type: ignore

# Store seen networks
networks = set()

# Callback function to process packets
def sniff_packet(pkt):
    if pkt.haslayer(Dot11Beacon): # type: ignore
        ssid = pkt[Dot11Elt].info.decode() # type: ignore
        bssid = pkt[Dot11].addr2 # type: ignore
        if (bssid, ssid) not in networks:
            networks.add((bssid, ssid))
            print(f"📶 SSID: {ssid}, BSSID: {bssid}")

# Interface in monitor mode (change to your interface)
iface = "wlan0mon"

print("🔍 Scanning for Wi-Fi networks. Press Ctrl+C to stop.")
sniff(iface=iface, prn=sniff_packet, store=0) # type: ignore