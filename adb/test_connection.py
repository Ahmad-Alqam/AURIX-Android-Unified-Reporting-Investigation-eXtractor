
import argparse
from pathlib import Path

from .adb_connection import ADBConnection, ADBConnectionError


def main():
    bundled_adb = Path(__file__).resolve().parent / "ADBTOOL" / "adb.exe"
    default_adb_path = str(bundled_adb) if bundled_adb.is_file() else "adb"

    parser = argparse.ArgumentParser(
        description="AURIX - Android ADB Connection Test"
    )

    # Optional device selection when multiple devices are connected.
    parser.add_argument("--serial", default=None)

    # Optional custom path to the ADB executable.
    parser.add_argument("--adb-path", default=default_adb_path)

    args = parser.parse_args()

    print("======================================")
    print("      AURIX - ADB Connection Test")
    print("======================================")

    try:
        # Initialize the ADB connection.
        adb = ADBConnection(args.adb_path)

        print("\n[+] Searching for connected devices...")

        devices = adb.get_connected_devices()

        if not devices:
            print("[-] No Android devices detected.")
            return

        # Only authorized devices are eligible for communication.
        authorized_devices = [
            device for device in devices
            if device["status"] == "device"
        ]

        if not authorized_devices:
            print("[-] No authorized devices found.")
            print("[-] Please enable and authorize USB debugging.")
            return

        # Require explicit selection when multiple devices are ready.
        if args.serial:
            selected = next(
                (
                    device for device in authorized_devices
                    if device["serial"] == args.serial
                ),
                None
            )

            if selected is None:
                print("[-] Selected device is not authorized or found.")
                return

        elif len(authorized_devices) > 1:
            print("[-] Multiple authorized devices detected.")
            print("[-] Specify a device using --serial.")
            return

        else:
            selected = authorized_devices[0]

        serial = selected["serial"]

        print("[+] Authorized device detected.")
        print("[+] Retrieving device information...")

        device_info = adb.get_device_info(serial)
        rooted = adb.is_rooted(serial)

        print("\n========= DEVICE INFORMATION =========")
        print(f"Manufacturer    : {device_info['manufacturer']}")
        print(f"Model           : {device_info['model']}")
        print(f"Android Version : {device_info['android_version']}")
        print(f"SDK Version     : {device_info['sdk_version']}")
        print(f"Rooted          : {'Yes' if rooted else 'No'}")
        print("======================================")

        print("\n[+] ADB connection successful!")

    except ADBConnectionError as error:
        print(f"\n[-] Error: {error}")


if __name__ == "__main__":
    main()
