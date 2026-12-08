import platform
import os
import json
import argparse
import getpass
import logging
import pwd
import grp
import psutil
import subprocess
import shutil
import re
import socket
import ipaddress
from datetime import datetime
from pathlib import Path

#Distribution families and package backends
#debian / ubuntu family
debian_family = {
    "debian", "ubuntu", "linuxmint", "elementary",
    "pop", "kali", "parrot", "raspbian", "devuan",
    "mx", "zorin", "deepin", "neon", "antix",
    "q4os", "pureos"
}
#red hat family
redhat_family = {
    "rhel", "centos", "fedora", "rocky", "almalinux",
    "ol", "oracle", "amzn", "amazon",
    "cloudlinux", "eurolinux", "scientific"
}
#arch family
arch_family = {
    "arch", "manjaro", "endeavouros", "arcolinux",
    "garuda", "cachyos", "artix", "blackarch",
    "steamos", "parabola"
}
#gentoo / portage family
gentoo_family = {
    "gentoo", "calculate"
}
#alpine
alpine_family = {
    "alpine"
}
#suse family
suse_family = {
    "suse", "opensuse", "opensuse-leap",
    "opensuse-tumbleweed", "sles", "sled"
}
#slackware family
slackware_family = {
    "slackware", "salix"
}
#independent package systems
void_family = {"void"}
nix_family = {"nixos"}
solus_family = {"solus"}
sabayon_family = {"sabayon"}

pkg_backend_map = {
    "dpkg": debian_family,
    "rpm": redhat_family | suse_family,
    "pacman": arch_family,
    "portage": gentoo_family,
    "apk": alpine_family,
    "slackware": slackware_family,
    "xbps": void_family,
    "nix": nix_family,
    "eopkg": solus_family,
    "equo": sabayon_family
}

available_pkg_tools = {
    #native package database / inventory tools
    "dpkg": shutil.which("dpkg-query"),
    "rpm": shutil.which("rpm"),
    "pacman": shutil.which("pacman"),
    "apk": shutil.which("apk"),
    "xbps": shutil.which("xbps-query"),
    #gentoo / portage
    "portage_qlist": shutil.which("qlist"),
    "portage_equery": shutil.which("equery"),
    "portageq": shutil.which("portageq"),
    #nix
    "nix": shutil.which("nix"),
    "nix_env": shutil.which("nix-env"),
    #solus / sabayon
    "eopkg": shutil.which("eopkg"),
    "equo": shutil.which("equo"),
    #other package systems
    "guix": shutil.which("guix"),
    "cave": shutil.which("cave"),
    "swupd": shutil.which("swupd"),
    "urpmq": shutil.which("urpmq"),
    #high-level package management frontends
    "apt": shutil.which("apt"),
    "dnf": shutil.which("dnf"),
    "zypper": shutil.which("zypper"),
    "yum": shutil.which("yum"),
    "tdnf": shutil.which("tdnf"),
    #immutable / image-based systems
    "rpm_ostree": shutil.which("rpm-ostree"),
    #cross-distribution package sources
    "flatpak": shutil.which("flatpak"),
    "snap": shutil.which("snap")
}

backend_tool_map = {
    "dpkg": ["dpkg"],
    "rpm": ["rpm"],
    "pacman": ["pacman"],
    "apk": ["apk"],
    "xbps": ["xbps"],
    "portage": ["portage_qlist", "portage_equery", "portageq"],
    "nix": ["nix", "nix_env"],
    "eopkg": ["eopkg"],
    "equo": ["equo"]
}

project_path = Path(__file__).resolve().parent.parent   #sciezka do platformy = sciezka bezwzgl. do main.py -> /src -> /platforma
log_path = project_path / "logs/collector.log"
log_path.parent.mkdir(parents=True, exist_ok=True)

#logging
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(message)s",
    filename=log_path
)

#sys info
def collect_info(quiet):
    logging.info("Collector started.")
    logging.debug("Gathering data...")

    sys_name = platform.system()
    ver = platform.release()
    host = platform.node()
    arch = platform.machine()
    cpu_c = os.cpu_count()
    date = datetime.now()
    usr = getpass.getuser()
    path = Path.cwd()

    sys_info = {
        "hostname": host,
        "system": sys_name,
        "release": ver,
        "cpu architecture": arch,
        "cpu threads": cpu_c,
        "timestamp": date.isoformat(), #strftime("%H:%M:%S %d.%b.%Y"),
        "username": usr,
        "working directory": str(path)
    }

    logging.info("Finished.")

    if quiet is not True:
        print("\n== SYSTEM INFO ==\n")

        print(f'{"Hostname"}: {host}')
        print(f'{"System"}: {sys_name}')
        print(f'{"Release"}: {ver}')
        print(f'{"CPU Architecture"}: {arch}')
        print(f'{"CPU Threads"}: {cpu_c}')
        print(f'{"Timestamp"}: {date.isoformat()}')
        print(f'{"Username"}: {usr}')
        print(f'{"Working directory"}: {str(path)}')
        print("-" * 50)

    return sys_info

#uzytkownicy
def collect_user(quiet):
    users = []

    for user in pwd.getpwall():
        users.append({
            "username": user.pw_name,
            "uid": user.pw_uid,
            "gid": user.pw_gid,
            "home": user.pw_dir,
            "shell": user.pw_shell
        })

    if quiet is not True:
        print("\n== USERS ==")
        print(f"Total users: {len(pwd.getpwall())}\n")

        for user in users[:5]:
            print(f'Username: {user["username"]:<50}')
            print(f'UID: {user["uid"]}')
            print(f'GID: {user["gid"]}')
            print(f'Home: {user["home"]}')
            print(f'Shell: {user["shell"]}')
            print("-" * 50)

        if len(users) > 5:
            print(f"... and {len(users) - 5} more users.")

    return users

#grupy
def collect_groups(quiet):
    groups = []

    for group in grp.getgrall():
        groups.append({
            "name": group.gr_name,
            "gid": group.gr_gid,
            "members": group.gr_mem
        })

    if quiet is not True:
        print("\n== GROUPS ==")
        print(f"Total groups: {len(grp.getgrall())}\n")

        for group in groups[:5]:
            print(f'Name: {group["name"]:<50}')
            print(f'GID: {group["gid"]}')
            print(f'Members: {group["members"]}')
            print("-" * 50)

        if len(groups) > 5:
            print(f"... and {len(groups) - 5} more groups.")

    return groups

#processes
def collect_proc(quiet):
    processes = []

    for proc in psutil.process_iter():
        try:
            executable = proc.exe()
        except psutil.Error:
            executable = None
        
        try:
            processes.append({
                "name": proc.name(),
                "pid": proc.pid,
                "username": proc.username(),
                "executable": executable,
                "created": proc.create_time()   
            })
        except psutil.Error as error:
            logging.warning(f"Could not collect process information: {error}")

    if quiet is not True:
        print("\n== PROCESSES ==")
        print(f"Total processes: {len(processes)}\n")

        for proc in processes[:5]:
            print(f'Name: {proc["name"]:<50}')
            print(f'PID: {proc["pid"]}')
            print(f'Username: {proc["username"]}')
            print(f'Executable: {proc["executable"]}')
            print(f'Created: {proc["created"]}')
            print("-" * 50)

        if len(processes) > 5:
            print(f"... and {len(processes) - 5} more processes.")

    return processes

#services
def collect_services(quiet):
    try:
        result = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--all", "--output=json", "--no-pager"],
            capture_output=True,
            text=True,
            check=True
        )
        
        raw_services = json.loads(result.stdout)

        services = []

        for service in raw_services:
            services.append({
                "name": service["unit"],
                "load": service["load"],
                "active": service["active"],
                "sub": service["sub"],
                "description": service["description"]
            })
    except (FileNotFoundError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        logging.error(f"Could not collect service information: {error}")
        return []

    if quiet is not True:
        print("\n== SERVICES ==")
        print(f"Total services: {len(services)}\n")

        for service in services[:5]:
            print(f'Name: {service["name"]}')
            print(f'Load: {service["load"]}')
            print(f'Active: {service["active"]}')
            print(f'Sub: {service["sub"]}')
            print(f'Description: {service["description"]}')
            print("-" * 50)

        if len(services) > 5:
            print(f"... and {len(services) - 5} more services.")

    return services

#detect distro
def detect_distribution():
    os_info = platform.freedesktop_os_release()
    distro = os_info.get("ID", "").lower()
    family = os_info.get("ID_LIKE", "").lower().split()
    return distro, family

def detect_pkg_backend(distro, family, pkg_backend_map):
    for backend, distros in pkg_backend_map.items():
        if distro in distros:
            return backend

    for family_id in family:
        for backend, distros in pkg_backend_map.items():
            if family_id in distros:
                return backend
    else:
        logging.warning("Could not detect package backend.")
        return None

def detect_pkg_tool(backend):
    if backend == "slackware":
        slackware_db = Path("/var/log/packages")
        if slackware_db.exists() and slackware_db.is_dir():
            return {
                "backend": backend,
                "tool": None,
                "path": slackware_db,
                "source_type": "database"
            }
        return None

    tools = backend_tool_map.get(backend, [])
    for tool in tools:
        tool_path = available_pkg_tools.get(tool)

        if tool_path is not None:
            return {
                "backend": backend,
                "tool": tool,
                "path": tool_path,
                "source_type": "executable"
            }
    else:
        logging.warning(f"No available tool found for backend: {backend}")
        return None

#pkg adapters
def collect_dpkg_packages(tool_path):
    command = [tool_path, "-W", "-f=${binary:Package}\t${Version}\n"]
    output = run_pkg_command(command)

    if output is None:
        return None
    
    return parse_pkg_output(output)

def collect_rpm_packages(tool_path):
    command = [tool_path, "-qa", "--qf", "%{NAME}\t%{VERSION}\n"]
    output = run_pkg_command(command)

    if output is None:
        return None
    
    return parse_pkg_output(output)

def collect_pacman_packages(tool_path):
    command = [tool_path, "-Q"]
    output = run_pkg_command(command)
    
    if output is None:
        return None
    
    packages = []

    for line in output.splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) != 2:
            continue

        packages.append({
            "name": parts[0],
            "version": parts[1]
        })

    return packages

def collect_apk_packages(tool_path):
    command = [tool_path, "info", "-v"]
    output = run_pkg_command(command)

    if output is None:
        return None

    packages = []

    for line in output.splitlines():

        package = parse_pkg_identifier(line)

        if package is not None:
            packages.append(package)

    return packages

def collect_xbps_packages(tool_path):
    command = [tool_path, "-l"]
    output = run_pkg_command(command)

    if output is None:
        return None

    packages = []

    for line in output.splitlines():
        parts = line.split()

        if len(parts) < 2:
            continue

        package = parse_pkg_identifier(parts[1])

        if package is not None:
            packages.append(package)

    return packages

def collect_portage_packages(tool_name, tool_path):
    if tool_name == "portage_qlist":
        command = [tool_path, "-Iv"]
    elif tool_name == "portage_equery":
        command = [tool_path, "list", "*"]
    else:
        logging.error(f"Unsupported Portage tool: {tool_name}")
        return None

    output = run_pkg_command(command)

    if output is None:
        return None

    packages = []

    for line in output.splitlines():
        parts = line.split()

        if not parts:
            continue

        package = parse_pkg_identifier(parts[-1])

        if package is not None:
            packages.append(package)

    return packages

def collect_slackware_packages(database_path):
    packages = []

    try:
        for entry in database_path.iterdir():
            if not entry.is_file():
                continue

            parts = entry.name.rsplit("-", maxsplit=3)

            if len(parts) != 4:
                logging.warning(
                    f"Invalid Slackware package entry: {entry.name}"
                )
                continue

            name, version, architecture, build = parts

            packages.append({
                "name": name,
                "version": version
            })

    except PermissionError as error:
        logging.error(f"Cannot access Slackware package database: {error}")
        return None
    except OSError as error:
        logging.error(f"Slackware database error: {error}")
        return None

    return packages

pkg_adapters = {
    "dpkg": collect_dpkg_packages,
    "rpm": collect_rpm_packages,
    "pacman": collect_pacman_packages,
    "apk": collect_apk_packages,
    "xbps": collect_xbps_packages,
    "portage": collect_portage_packages,
    "slackware": collect_slackware_packages
}

def run_pkg_command(command):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True,
            encoding="utf-8",
            errors="replace"
        )
        return result.stdout
    except FileNotFoundError as error:
        logging.error(f"Package tool not found: {error}")
    except PermissionError as error:
        logging.error(f"Permission denied: {error}")
    except subprocess.CalledProcessError as error:
        logging.error(f"Package command failed with exit code {error.returncode}: {error.stderr}")
    except OSError as error:
        logging.error(f"System error occurred while executing package command: {error}")
    return None

def parse_pkg_output(output):
    packages = []
    for line in output.splitlines():
        name, separator, version = line.partition("\t")
        if not separator:
            logging.warning(f"Unexpected line format: {line}")
            continue

        packages.append({
            "name": name.strip(),
            "version": version.strip()
        })
    return packages

def parse_pkg_identifier(identifier):
    identifier = identifier.strip()
    if "/" in identifier:
        identifier = identifier.rsplit("/", maxsplit=1)[-1]

    match = re.match(
        r"^(?P<name>.+)-(?P<version>\d[^/]*)$",
        identifier
    )

    if not match:
        return None

    return {
        "name": match.group("name"),
        "version": match.group("version") or ""
    }

#packages
def collect_packages(quiet):
    #Detect distribution and family
    distro, family = detect_distribution()

    #Detect pkg backend
    backend = detect_pkg_backend(distro, family, pkg_backend_map)

    if backend is None:
        logging.error(f"Unsupported distribution: {distro}")
        return None

    #Detect pkg tool
    tool_info = detect_pkg_tool(backend)

    if tool_info is None:
        logging.error(f"No available tool found for backend: {backend}")
        return None

    #Select adapter
    adapter = pkg_adapters.get(backend)
    if backend == "portage":
        if tool_info["tool"] is None:
            return None

        packages = collect_portage_packages(tool_info["tool"], tool_info["path"])
    elif backend == "slackware":
        packages = collect_slackware_packages(tool_info["path"])
    elif adapter is not None:
        packages = adapter(tool_info["path"])
    else:
        logging.error(f"No adapter found for backend: {backend}")
        return None

    #Adapter result
    if packages is None:
        logging.error(f"Failed to collect packages for backend: {backend}")
        return None

    #Display
    if not quiet:
        print("\n== PACKAGES ==")
        print(f"Distribution: {distro}")
        print(f"Backend: {backend}")
        print()
        print(f"Total packages: {len(packages)}\n")

        for package in packages[:5]:
            print(f'Name: {package["name"]}')
            print(f'Version: {package.get("version", "")}')
            print("-" * 50)

        if len(packages) > 5:
            print(f"... and {len(packages) - 5} more packages.")

    return packages

#Collect network information
def collect_network_interfaces(quiet=False):
    interfaces = []
    try:
        addresses = psutil.net_if_addrs()
        interface_stats = psutil.net_if_stats()

        for interface, addresses in addresses.items():
            iface_info = {
                "name": interface,
                "mac_addr": None,
                "ipv4": [],
                "ipv6": [],
                "is_up": None,
                "mtu": None,
                "speed": None,
                "duplex": None,
                "flags": None
            }

            stats = interface_stats.get(interface)
            if stats is not None:
                iface_info["is_up"] = stats.isup
                iface_info["mtu"] = stats.mtu
                iface_info["speed"] = stats.speed
                iface_info["duplex"] = stats.duplex
                iface_info["flags"] = getattr(stats, "flags", None)

            for addr in addresses:
                #mac
                if addr.family == psutil.AF_LINK:
                    iface_info["mac_addr"] = addr.address
                #ipv4
                elif addr.family == socket.AF_INET:
                    ipv4_info = {
                        "ip_addr": addr.address,
                        "netmask": addr.netmask,
                        "network_address": None,
                        "broadcast": addr.broadcast,
                        "ptp": addr.ptp
                    }
                    if addr.address and addr.netmask:
                        try:
                            network = ipaddress.ip_interface(f"{addr.address}/{addr.netmask}").network
                            ipv4_info["network_address"] = str(network.network_address)
                        except ValueError as e:
                            logging.warning(f"Invalid IPv4 address configuration for: {interface}: {e}")

                    iface_info["ipv4"].append(ipv4_info)
                #ipv6
                elif addr.family == socket.AF_INET6:
                    ipv6_info = {
                        "ip_addr": addr.address,
                        "netmask": addr.netmask,
                        "network_address": None,
                        "broadcast": None,
                        "ptp": addr.ptp
                    }
                    if addr.address and addr.netmask:
                        try:
                            ip_address = addr.address.split("%", 1)[0]

                            #Zamiana maski IPv6 na liczbę bitów prefiksu
                            mask = ipaddress.IPv6Address(addr.netmask)
                            mask_int = int(mask)
                            prefix = bin(mask_int).count("1")

                            #Sprawdzenie, czy maska jest ciągła
                            expected_mask = (
                                ((1 << 128) - 1) ^ ((1 << (128 - prefix)) - 1)
                                if prefix > 0 else 0
                            )

                            if mask_int != expected_mask:
                                raise ValueError("Non-contiguous IPv6 netmask")

                            network = ipaddress.IPv6Network(
                                (ip_address, prefix),
                                strict=False
                            )

                            ipv6_info["network_address"] = str(network.network_address)

                        except ValueError as e:
                            logging.warning(
                                f"Invalid IPv6 configuration for {interface}: {e}"
                            )

                    iface_info["ipv6"].append(ipv6_info)

            interfaces.append(iface_info)

    except (psutil.Error, OSError) as e:
        logging.warning(f"Error occurred while collecting network interfaces: {e}")
        return None

    if not quiet:
        print("\n== NETWORK INTERFACES ==")

        for iface in interfaces:
            print(f'\nInterface: {iface["name"]}')
            print(f'MAC Address: {iface["mac_addr"]}')
            
            print(f'IPv4 Addresses:')
            for ipv4 in iface["ipv4"]:
                print(f'  - Address: {ipv4["ip_addr"]}')
                print(f'    Netmask: {ipv4["netmask"]}')
                print(f'    Network Address: {ipv4["network_address"]}')
                print(f'    Broadcast: {ipv4["broadcast"]}')
                print(f'    PTP: {ipv4["ptp"]}')

            print(f'IPv6 Addresses:')
            for ipv6 in iface["ipv6"]:
                print(f'  - Address: {ipv6["ip_addr"]}')
                print(f'    Netmask: {ipv6["netmask"]}')
                print(f'    Network Address: {ipv6["network_address"]}')

            print(f'Interface UP: {iface["is_up"]}')
            print(f'MTU: {iface["mtu"]}')
            print(f'Speed: {iface["speed"]} Mbps')
            print(f'Duplex: {iface["duplex"]}')
            print(f'Flags: {iface["flags"]}')
            print("-" * 50)

    return interfaces

#routes
def collect_routes(quiet=False):
    routes = {
        "ipv4": [],
        "ipv6": [],
        "default_gateways": {
            "ipv4": [],
            "ipv6": []
        }
    }

    route_ipv4 = None
    route_ipv6 = None

    try:
        result_ipv4 = subprocess.run(
            ["ip", "-j", "-4", "route", "show", "table", "all"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True
        )

        route_ipv4 = json.loads(result_ipv4.stdout)
    except FileNotFoundError as e:
        logging.error(f"Command not found: {e}")
    except subprocess.CalledProcessError as e:
        logging.error(f"Command failed: {e}")
    except json.JSONDecodeError as e:
        logging.error(f"Invalid JSON: {e}")
    except OSError as e:
        logging.error(f"System error: {e}")

    try:
        result_ipv6 = subprocess.run(
            ["ip", "-j", "-6", "route", "show", "table", "all"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True
        )

        route_ipv6 = json.loads(result_ipv6.stdout)

    except FileNotFoundError as e:
        logging.error(f"Command not found: {e}")
    except subprocess.CalledProcessError as e:
        logging.error(f"Command failed: {e}")
    except json.JSONDecodeError as e:
        logging.error(f"Invalid JSON: {e}")
    except OSError as e:
        logging.error(f"System error: {e}")

    for route_list, v in [(route_ipv4, "ipv4"), (route_ipv6, "ipv6")]:
        if route_list is None:
            continue


        for route in route_list:
            destination = route.get("dst")

            route_info = {
                "destination": destination,
                "gateway": route.get("gateway"),
                "interface": route.get("dev"),
                "metric": route.get("metric"),
                "protocol": route.get("protocol"),
                "scope": route.get("scope"),
                "source": route.get("prefsrc", route.get("src")),
                "table": route.get("table"),
                "type": route.get("type"),
                "flags": route.get("flags"),
                "is_default": destination in ("default", "0.0.0.0/0", "::/0")
            }

            routes[v].append(route_info)

            if route_info["is_default"]:
                routes["default_gateways"][v].append(route_info)

            if route_ipv4 is None and route_ipv6 is None:
                logging.error("Failed to collect both IPv4 and IPv6 routes.")
                return None

    if not quiet:    
        print (f"\n== ROUTES ==")

        for v in ("ipv4", "ipv6"):
            print(f"\n--- {v.upper()} ---")

            if not routes[v]:
                print("No routes found.")
                continue

            for route in routes[v]:
                print(f"\nDestination: {route['destination']}")
                print(f"Gateway: {route['gateway']}")
                print(f"Interface: {route['interface']}")
                print(f"Metric: {route['metric']}")
                print(f"Protocol: {route['protocol']}")
                print(f"Scope: {route['scope']}")
                print(f"Source: {route['source']}")
                print(f"Table: {route['table']}")
                print(f"Type: {route['type']}")
                print(f"Default route: {route['is_default']}")

        print("\n--- DEFAULT GATEWAYS ---")

        for v in ("ipv4", "ipv6"):
            print(f"\n{v.upper()}:")

            if not routes["default_gateways"][v]:
                print("No default gateway found.")
                continue

            for gateway in routes["default_gateways"][v]:
                print(f"Gateway: {gateway['gateway']}")
                print(f"Interface: {gateway['interface']}")
                print(f"Metric: {gateway['metric']}")

    return routes

#------------------------------------------------------------------------------------------------------------------------------------------------------------------------

#saving
def save_sys_info(output, report, quiet=False):
    # Lokalizacja katalogu głównego projektu
    #project_path = Path(__file__).resolve().parent.parent   #sciezka do platformy = sciezka bezwzgl. do main.py -> /src -> /platforma

    # Docelowy plik JSON
    output_path = project_path / output                      #sciezka zapisu = sciezka do platformy + data/system_info.json

    # Utworzenie katalogu docelowego
    #output_path.parent.mkdir(parents=True, exist_ok=True)   #jezeli katalog docelowy nie istnieje, tutaj zostaje utworzony w katalogu nadrzędnym

    try:
        logging.info("Saving...")
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with open(output_path, "w", encoding="utf8") as file:
            json.dump(report, file, indent=4, ensure_ascii=False)
    except OSError as error:
        print(f"Error: {error}")
        logging.exception("Error occurred while saving system information.")
        raise SystemExit(1)
    else:
        logging.info("Saved successfully.")
        print("[!] System information saved.")
        print(f"[!] Full report path: {output_path.resolve()}")

#argparse
parser = argparse.ArgumentParser(description="platform system collector")

parser.add_argument(
        "-o",
        "--output",
        default="reports/system_info.json",
        help="Path to output JSON file"
)
parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Disable console output"
)
args = parser.parse_args()


#wywołania
sys_info = collect_info(quiet=args.quiet)
interfaces = collect_network_interfaces(quiet=args.quiet)
routes = collect_routes(quiet=args.quiet)
users = collect_user(quiet=args.quiet)
groups = collect_groups(quiet=args.quiet)
processes = collect_proc(quiet=args.quiet)
services = collect_services(quiet=args.quiet)
packages = collect_packages(quiet=args.quiet)

report = {
    "system_information": sys_info,
    "network_interfaces": interfaces,
    "routes": routes,
    "users": users,
    "groups": groups,
    "processes": processes,
    "services": services,
    "packages": packages
}

save_sys_info(
    args.output,
    report=report,
    quiet=args.quiet
)
