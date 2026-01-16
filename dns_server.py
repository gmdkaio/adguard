#!/usr/bin/env python3
"""
DNS Server - Version 3(forgot to update in the last one but whatever. -_-)
Answering the queries now instead of just listening and printing(1st ver) or parsing and printing(2nd ver) (Both useless, this one will be a little less useless I think) 
"""

import socket 
from dnslib import DNSRecord, DNSHeader, RR, A, QTYPE

# Moved the dict to outside of the function because the comments are crowding the code a little bit 
type_names = {
    1: 'A',          # "What's the IPv4 address?" (most common)
    28: 'AAAA',      # "What's the IPv6 address?" (newer internet)
    5: 'CNAME',      # "Is this domain an alias for another domain?"
    12: 'PTR',       # "What domain name belongs to this IP address?" (reverse lookup)
    2: 'NS',         # "Which servers manage this domain?"
    15: 'MX',        # "Where should I send email for this domain?"
    6: 'SOA',        # "Who's in charge of this domain?" (admin info)
    16: 'TXT',       # "Any text notes about this domain?" (used for verification)
} # Common DNS query types, IANA DNS Parameters registry has all of them apparently, got this list from bluecatnetwork or something 

# DNS Protocol Basics - Reminders for myself
# - DNS messages are sent over UDP (usually) on port 53 
# - Client sends a query packet asking "what is the IP for domain x?(like mozilla.org or google.com)"
# - Server responds with an answer packet containing the IP address for that domain

def create_dns_response(dns_query, ip_address):
    """
    Creates a DNS response packet

    Args:
        dns_query (DNSRecord): The original DNS query
        ip_address (str): The IP address to respond with(return)

    Returns:
        bytes: The DNS response packet in bytes ready to send 
    """
    # Create a response based on the query 
    # Copy the querys ID so the client knows the response matches their question(Unrelated but I think I understand the requests library better now)
    response = DNSRecord(
        DNSHeader(
            id=dns_query.header.id, # Match the query ID
            qr = 1,               # QR=1 means this is a response (not a query) Difference between query and response > query = question, response = answer(obviously, 0 reason to specify this)
            aa = 1,               # AA=1 means authoritative(like sudo? idk if thats the case)
            ra = 1                # RA=1 means recursion is available(Allows to ask others)
        ),
        q = dns_query.q # Echo back the original question
    )

    # Add the answer (the IP address)
    # RR = Resource Record(the answer to the question > query/response(again, obvious))
    # A = Address record (Ipv4)
    response.add_answer(
        RR(
            rname=dns_query.q.qname, # The domain name being queried(or asked about)
            rtype=QTYPE.A,          # Type A query (IPv4 address)
            rdata=A(ip_address),   # The actual IP address to return 
            ttl=60                # TTL = Time to live (how long the client can cache this response) in seconds
        )
    )

    return response.pack() # Convert the DNSRecord to bytes for sending over the network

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

        try: 
            # Parse the DNS query using dnslib
            dns_query = DNSRecord.parse(data)
            # Extract the domain name being queried 
            domain = str(dns_query.q.qname) # qname = query name, dns_query.q = first question in the query
            query_type = dns_query.q.qtype # qtype = query type (A, AAAA, etc)

            # Convert query type number to name(or string)
            query_type_name  = type_names.get(query_type, f'Type {query_type}') # Imagine doing this without the dnslib lol 

            # Print the query info
            print(f"  Query from {client_address[0]}:{client_address[1]}") # Tuple with (IP, port)
            print(f"  Domain: {domain}") 
            print(f"  Type: {query_type_name}")
            print(f"  Packet size : {len(data)} bytes\n") # \n instead of a new print() because that was retarded and idk why i did that before

            # For now, return a fake ip address for all queries
            # This will block everything (all domains point to nowhere)
            fake_ip = "0.0.0.0" # 0.0.0.0 = nowhere = blocked 

            # Create and send DNS response(Only for A type queries for now)
            if query_type == 1: # Type A query(IPv4), qtype 1 = A
                response= create_dns_response(dns_query, fake_ip)
                server_socket.sendto(response, client_address) # sendto(data, address)
                print(f"  Responded with fake IP {fake_ip}")
            else:
                print(f"  Unsupported query type {query_type_name}, no response sent.\n")

        except Exception as e:
            print(f"Error parsing DNS query from {client_address}: {e}")
            print(f"Raw data: {data.hex()}") 

if __name__ == "__main__":
    print("=" * 50)
    print("DNS Adblocker - Learning version")
    print("=" * 50 + "\n") # Same as before, the print was retarded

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


# Used different dig commands this time for the domain and query types
# dig @127.0.0.1 google.com
# dig @127.0.0.1 youtube.com
# dig @127.0.0.1 github.com

# Tested different query types with dig for the unsupported type response part 
# AAAA (IPv6)
# dig @127.0.0.1 google.com AAAA
#  (Mail servers)
# dig @127.0.0.1 google.com MX
# TXT (Text records)
# dig @127.0.0.1 google.com TXT
# NS (Name servers)
# dig @127.0.0.1 google.com NS
# CNAME (Alias)
# dig @127.0.0.1 www.github.com CNAME