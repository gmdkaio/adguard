#!/usr/bin/env python3
"""
Mininam DNS server - Learning Project
The server just listens for DNS queries and prints them out
"""

import socket 

# DNS Protocol Basics - Reminders for myself
# - DNS messages are sent over UDP (usually) on port 53 
# - Client sends a query packet asking "what is the IP for domain x?(like mozilla.org or google.com)"
# - Server responds with an answer packet containing the IP address for that domain

def start_dns_server():
    """
    Starts a basic DNS server that listens on port 53 
    """

    # Create the UDP socket
    # AF_INET is for IPv4, SOCK_DGRAM is for UDP
    server_socket = socket.socket(socket.AF_INET, socket. SOCK_DGRAM)

    # Bind the socket to all interfaces(0.0.0.0) on port 53
    # Port 53 is the standart DNS port
    # Note: need sudo/admin to bind ports below 1024/ Why? Priviledged ports, Why? Security reasons. Dont really understand this part. Will read more later ig 
    server_adress = ('0.0.0.0', 53)
    server_socket.bind(server_adress) # Why not just server_socket.bind(('', 53)) ? Guess if I want to change the IP later or make it a variable

    print("DNS server started on port 53")
    print("Waiting for DNS queries... \n") 

    # Main server loop 
    while True:
        #Receive data from client
        #recvfrom() returns data (data, client_address) 
        data, client_address = server_socket.recvfrom(512) # Why 512? DNS over UDP has a max size of 512 bytes unless EDNS is used, recv uses buffer size as parameter

        print(f"Received DNS query from {client_address[0]}:{client_address[1]}") # Why [0] and [1]? client_address is a tuple (IP, port). like i said earlier but FORGOT. recvfrom(DATA, ADRESS), so a tuple. 
        print(f"Raw data length: {len(data)} bytes")
        print(f"Raw data (hex): {data.hex()[:100]}") # Print first 100 chars of hex representation of data, also first 50 bytes(2 chars per byte)

        print() # Just a newline for better readability

        # TODO: Parse DNS query and send a response

if __name__ == "__main__":
    print("=" * 50)
    print("DNS Adblocker - Learning version")
    print("=" * 50)
    print() # Again, better readability etc 

    try:
        start_dns_server()
    except PermissionError:
        print("Error: Need root/admin privilege to bind to port 53.")
        print("Run with sudo python3 dns_server.py")
    except KeyboardInterrupt:
        print("\nDNS server stopped by user.")
    except Exception as e:
        print(f"An error occurred: {e}") # In case of unexpected errors, Debugging purposes/Usual error handling. 


# Using dig @127.0.0.1 google.com to test the server(Just open terminal and run that command while the server is running)
# How does dig work? dig sent 4 DNS queries to the server (it retries when it doesn't get a response)
# Each query is 51 bytes of binary data
# The hex data contains "google.com" - the domain being queried

# DNS Packet response: 06676f6f676c6503636f6d0000010001 
# Breakdown of the hex data: 
# 06 - length of "google" (6 bytes)
# 67 6f 6f 67 6c 65 - "google" in ASCII(Im NOT learning ASCII)
# 03 - length of the next part (3 bytes)
# 63 6f 6d - "com" in ASCII(Again, will never remember or learn how to read this)
# 00 - null byte indicating end of domain name
# 00 01 - Type A query (A record for IPv4 address)

# So the query asks: "What is the IPv4 address for google.com?" 

# Next step: Extract and print the domain name from the DNS query packet (will use dnslib)