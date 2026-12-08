from pathlib import Path
import platform
   
primary_path = Path("/etc/os-release")
fallback_path = Path("/usr/lib/os-release")


def get_os_release():

    data = {}

    if primary_path.exists():
        release_info = primary_path
    elif fallback_path.exists():
        release_info = fallback_path
    else:
        return None


    with release_info.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line or "=" not in line:
                continue

            key, separator, value = line.partition("=")
            value = value.strip('"')

            data[key] = value

    return data

print(get_os_release())