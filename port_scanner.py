"""
Author: Danielle Lieberman
Program name: port scanner
Description: Scans ports 20–1024 on a target IP using TCP SYN packets to identify open ports
Date: 12.3.26
"""
from scapy.layers.inet import TCP, IP
from scapy.sendrecv import sr1, send
import sys
import random
import time

# Constants
START_PORT = 20
END_PORT = 1024
TIMEOUT = 0.5


def scan_port(target_ip, port):
    # Generate a random port number
    src_port = random.randint(1024, 65535)

    # Create the packet to be sent.
    packet = IP(dst=target_ip) / TCP(sport=src_port, dport=port, flags="S")

    # send the packet and wait for the response
    response = sr1(packet, timeout=TIMEOUT, verbose=False)

    # Return None if we got no response.
    if response is None:
        return None

    if TCP in response:
        tcp = response[TCP]

        # Check if SYN + ACK are included --> open port.
        # Perform an 'AND' and check if the right bits are ON.
        # 12 in hex 18 in decimal -> 0001 0010, meaning SYN and ACK bits.
        if tcp.flags & 0x12:
            # We close the connection attempt by sending RST packet.
            rst = IP(dst=target_ip) / TCP(dport=tcp.sport, sport=src_port, flags="R")
            send(rst, verbose=False)
            return "OPEN"

        # Check if RST + ACK are included --> closed port.
        # Perform an 'AND' and check if the right bits are ON.
        # 14 in hex means 20 in decimal -> 0001 0100, meaning RST and ACK bits.
        elif tcp.flags & 0x14:
            return "CLOSED"

    return None


def main():
    #check proper argument
    if len(sys.argv) != 2:
        print("Usage: python port_scanner.py <target_ip>")
        sys.exit(1)

    target_ip = sys.argv[1]

    print("Scanning " + target_ip + " from " + str(START_PORT) + " to " + str(END_PORT))

    # Holds the open ports.
    open_ports = []

    start_time = time.time()

    # Loop each port and check get its status (opened / closed)
    for port in range(START_PORT, END_PORT + 1): # +1 to include 1024
        status = scan_port(target_ip, port)

        if status == "OPEN":
            print("Port " + str(port) + " is open")
            open_ports.append(port)

    print("Scanning complete, open ports: " + str(open_ports))
    print("Scan time: " + str(round((time.time() - start_time), 2)) + " seconds")


if __name__ == "__main__":
    main()
