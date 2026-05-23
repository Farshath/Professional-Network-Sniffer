from scapy.all import (
    sniff,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    Raw,
    wrpcap
)

from colorama import Fore, Style, init
from datetime import datetime
import os

# -----------------------------------
# INITIALIZE COLORAMA
# -----------------------------------

init(autoreset=True)

# -----------------------------------
# CONFIGURATION
# -----------------------------------

PCAP_FILE = "capture.pcap"
PACKET_LIMIT = 50

# Store packets
captured_packets = []

# SYN flood tracking
syn_tracker = {}

# -----------------------------------
# PROTOCOL MAPPING
# -----------------------------------

PROTOCOLS = {
    1: "ICMP",
    6: "TCP",
    17: "UDP"
}

# -----------------------------------
# DISPLAY BANNER
# -----------------------------------

def banner():

    print(Fore.GREEN + Style.BRIGHT + """
====================================================
              PROFESSIONAL NETWORK SNIFFER
====================================================
""")

    print(Fore.YELLOW + "[*] Starting packet capture...")
    print(Fore.YELLOW + f"[*] Capturing {PACKET_LIMIT} packets...\n")


# -----------------------------------
# PROCESS PACKETS
# -----------------------------------

def process_packet(packet):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(Fore.CYAN + "\n================================================")
    print(Fore.YELLOW + f"[+] Packet Captured @ {timestamp}")
    print(Fore.CYAN + "================================================")

    # -----------------------------------
    # IPv4 PACKETS
    # -----------------------------------

    if packet.haslayer(IP):

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        protocol_number = packet[IP].proto

        protocol_name = PROTOCOLS.get(
            protocol_number,
            f"UNKNOWN ({protocol_number})"
        )

        print(Fore.GREEN + "[IPv4]")
        print(Fore.WHITE + f"Source IP      : {src_ip}")
        print(Fore.WHITE + f"Destination IP : {dst_ip}")
        print(Fore.WHITE + f"Protocol       : {protocol_name}")

    # -----------------------------------
    # IPv6 PACKETS
    # -----------------------------------

    elif packet.haslayer(IPv6):

        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

        print(Fore.GREEN + "[IPv6]")
        print(Fore.WHITE + f"Source IP      : {src_ip}")
        print(Fore.WHITE + f"Destination IP : {dst_ip}")

    else:

        print(Fore.RED + "[!] Non-IP Packet Detected")
        return

    # -----------------------------------
    # TCP ANALYSIS
    # -----------------------------------

    if packet.haslayer(TCP):

        sport = packet[TCP].sport
        dport = packet[TCP].dport
        flags = packet[TCP].flags

        print(Fore.MAGENTA + "\n[TCP DETAILS]")
        print(Fore.WHITE + f"Source Port      : {sport}")
        print(Fore.WHITE + f"Destination Port : {dport}")
        print(Fore.WHITE + f"Flags            : {flags}")

        # SYN FLOOD DETECTION

        if flags == "S":

            syn_tracker[src_ip] = syn_tracker.get(src_ip, 0) + 1

            if syn_tracker[src_ip] > 10:

                print(
                    Fore.RED +
                    Style.BRIGHT +
                    f"[ALERT] Possible SYN Flood Attack from {src_ip}"
                )

    # -----------------------------------
    # UDP ANALYSIS
    # -----------------------------------

    elif packet.haslayer(UDP):

        print(Fore.BLUE + "\n[UDP PACKET DETECTED]")

    # -----------------------------------
    # ICMP ANALYSIS
    # -----------------------------------

    elif packet.haslayer(ICMP):

        print(Fore.BLUE + "\n[ICMP PACKET DETECTED]")

    # -----------------------------------
    # PAYLOAD ANALYSIS
    # -----------------------------------

    if packet.haslayer(Raw):

        payload = packet[Raw].load

        print(Fore.YELLOW + "\n[PAYLOAD INFORMATION]")
        print(Fore.WHITE + f"Payload Size : {len(payload)} bytes")

        preview = payload[:50]

        print(Fore.WHITE + f"Payload Preview : {preview}")

    # -----------------------------------
    # STORE PACKET
    # -----------------------------------

    captured_packets.append(packet)

    print(Fore.CYAN + "\n================================================")


# -----------------------------------
# MAIN FUNCTION
# -----------------------------------

def main():

    banner()

    try:

        sniff(
            filter="ip or ip6",
            prn=process_packet,
            count=PACKET_LIMIT,
            store=False
        )

    except KeyboardInterrupt:

        print(Fore.RED + "\n[!] Capture Interrupted by User")

    finally:

        print(Fore.YELLOW + "\n[*] Saving packets...")

        wrpcap(PCAP_FILE, captured_packets)

        if os.path.exists(PCAP_FILE):

            print(Fore.GREEN + Style.BRIGHT +
                  f"[SUCCESS] Packets saved to: {PCAP_FILE}")

        else:

            print(Fore.RED + "[ERROR] Failed to save PCAP file")


# -----------------------------------
# ENTRY POINT
# -----------------------------------

if __name__ == "__main__":

    main()