def load_blocklist(filename):
    """
    Load domains from a blocklist file 

    Supports: 
    - Host files format(127.0.0.1 domain.com)
    - Plain domain list (one per line)
    - Comments (lines starting with #)

    Args:
        filename (str): Path to the blocklist file.
    Returns:
        set: A set of domains loaded from the blocklist.
    """

    blocked_domains = set()
    try:
        with open(filename, 'r') as file:
            for line in file:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue  # Skip empty lines and comments
                
                # Handle host file format
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ('0.0.0.0', '127.0.0.1'):
                    domain = parts[1]
                else:
                    domain = parts[0]

                # Normalize: add trailing dot
                if not domain.endswith('.'):
                    domain += '.'

                blocked_domains.add(domain.lower())

            print(f"Loaded {len(blocked_domains)} domains from {filename}")
    except FileNotFoundError:
        print(f"Blocklist file {filename} not found.")
    except Exception as e:
        print(f"Error loading blocklist from {filename}: {e}")

    return blocked_domains