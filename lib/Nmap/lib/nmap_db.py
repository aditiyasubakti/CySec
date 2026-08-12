"""
Nmap Database - Port lists, service probes, and common services
"""

# ============================================================================
# TOP PORTS LISTS
# ============================================================================
TOP_100_PORTS = [80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 1026, 2000, 2001, 5000, 1027, 625, 8000, 2002, 1028, 1029, 1030, 1031, 1032, 1033, 1034, 1035, 1036, 1037, 1038, 1039, 1040, 1041, 1042, 1043, 1044, 1045, 1046, 1047, 1048, 1049, 1050, 1051, 1052, 1053, 1054, 1055, 1056, 1057, 1058, 1059, 1060, 1061, 1062, 1063, 1064, 1065, 1066, 1067, 1068, 1069, 1070, 1071, 1072, 1073, 1074, 1075, 1076, 1077, 1078, 1079, 1080, 1081, 1082, 1083, 1084, 1085, 1086, 1087, 1088, 1089, 1090, 1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099, 1100]

TOP_1000_PORTS = TOP_100_PORTS + [20, 37, 42, 49, 79, 82, 83, 84, 85, 86, 87, 88, 89, 90, 99, 100, 106, 109, 119, 123, 124, 136, 137, 138, 144, 161, 162, 163, 179, 195, 211, 212, 222, 254, 255, 256, 259, 264, 280, 301, 306, 311, 340, 366, 389, 406, 407, 416, 417, 425, 427, 444, 481, 497, 500, 512, 513, 514, 515, 524, 541, 543, 544, 545, 554, 555, 563, 616, 631, 636, 646, 648, 666, 667, 668, 683, 687, 691, 705, 706, 707, 710, 711, 720, 722, 726, 749, 765, 777, 783, 787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901, 902, 903, 911, 912, 981, 987, 990, 992, 999, 1000, 1001, 1002, 1007, 1009, 1010, 1011, 1021, 1022, 1023, 1024, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49162, 49163, 65535]


# ============================================================================
# SERVICE PROBES
# ============================================================================
SERVICE_PROBES = {
    21: b"USER anonymous\r\n",
    22: b"SSH-2.0-Nmap-Scanner\r\n",
    25: b"EHLO test.local\r\n",
    53: b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    80: b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
    110: b"USER test\r\n",
    119: b"LIST\r\n",
    143: b"a001 CAPABILITY\r\n",
    443: b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
    465: b"EHLO test.local\r\n",
    587: b"EHLO test.local\r\n",
    993: b"a001 CAPABILITY\r\n",
    995: b"USER test\r\n",
    3306: b"\x73\x00\x00\x00\x03\x5f\xa3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
    6379: b"*1\r\n$4\r\nINFO\r\n",
    8080: b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
    8443: b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
    27017: b"\x3a\x00\x00\x00\x03\x00\x00\x00\xff\xff\xff\xff\x04\x00\x00\x00\x00\x00\x00\x00\x68\x65\x6c\x6c\x6f\x00\x00\x00\x00\x00\xff\xff\xff\xff",
}


# ============================================================================
# COMMON SERVICES
# ============================================================================
COMMON_SERVICES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 
    53: "DNS", 80: "HTTP", 110: "POP3", 119: "NNTP", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "SYSLOG", 587: "SUBMISSION",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "ORACLE",
    3306: "MYSQL", 3389: "RDP", 5432: "POSTGRESQL", 5900: "VNC",
    6379: "REDIS", 8080: "HTTP-ALT", 8443: "HTTPS-ALT", 9200: "ELASTICSEARCH",
    27017: "MONGODB", 161: "SNMP", 162: "SNMP-TRAP", 389: "LDAP", 636: "LDAPS",
    11211: "MEMCACHED", 5672: "AMQP", 15672: "RABBITMQ-MGMT", 2181: "ZOOKEEPER",
    9092: "KAFKA", 111: "RPCBIND", 135: "MSRPC", 139: "NETBIOS",
}


# ============================================================================
# SERVICE VERSION PATTERNS
# ============================================================================
SERVICE_VERSION_PATTERNS = [
    (r'Apache/([\d.]+)', 'Apache'),
    (r'nginx/([\d.]+)', 'nginx'),
    (r'OpenSSH[_\s]+([\d.]+)', 'OpenSSH'),
    (r'vsFTPd[_\s]+([\d.]+)', 'vsFTPd'),
    (r'ProFTPD[_\s]+([\d.]+)', 'ProFTPD'),
    (r'MySQL[_\s]+([\d.]+)', 'MySQL'),
    (r'PostgreSQL[_\s]+([\d.]+)', 'PostgreSQL'),
    (r'Microsoft[_-]IIS/([\d.]+)', 'IIS'),
    (r'PHP/([\d.]+)', 'PHP'),
    (r'OpenSSL/([\d.]+)', 'OpenSSL'),
    (r'SMTP.*?(\d+\.\d+)', 'SMTP'),
    (r'FTP.*?(\d+\.\d+)', 'FTP'),
    (r'SSH-(\d+\.\d+)', 'SSH'),
    (r'Redis[_\s]+v?([\d.]+)', 'Redis'),
    (r'MongoDB[_\s]+([\d.]+)', 'MongoDB'),
]


# ============================================================================
# TIMING CONFIGURATIONS
# ============================================================================
TIMING_CONFIGS = {
    "T0": {"threads": 10, "timeout": 5.0, "delay": 1.0},
    "T1": {"threads": 25, "timeout": 3.0, "delay": 0.5},
    "T2": {"threads": 50, "timeout": 2.0, "delay": 0.2},
    "T3": {"threads": 150, "timeout": 0.5, "delay": 0.0},
    "T4": {"threads": 300, "timeout": 0.3, "delay": 0.0},
    "T5": {"threads": 500, "timeout": 0.1, "delay": 0.0},
}


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================
def get_port_list(preset, start_port=1, end_port=1024):
    """Get port list based on preset"""
    if preset == "top100":
        return TOP_100_PORTS
    elif preset == "top1000":
        return TOP_1000_PORTS
    elif preset == "all":
        return list(range(1, 65536))
    else:  # custom
        try:
            return list(range(int(start_port), int(end_port) + 1))
        except:
            return list(range(1, 1025))


def get_timing_config(timing):
    """Get timing configuration"""
    return TIMING_CONFIGS.get(timing, TIMING_CONFIGS["T3"])


def get_service_for_port(port):
    """Get common service name for port"""
    import socket
    try:
        return socket.getservbyport(port, "tcp").upper()
    except:
        return COMMON_SERVICES.get(port, "UNKNOWN")