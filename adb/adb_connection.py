
import re
import shutil
import subprocess


class ADBConnectionError(Exception):
    """Custom exception for ADB connection errors."""
    pass


class ADBConnection:

    # Only allow these specific Android system properties.
    # This prevents arbitrary property names from being requested.
    ALLOWED_PROPERTIES = {
        "ro.product.manufacturer",
        "ro.product.model",
        "ro.build.version.release",
        "ro.build.version.sdk"
    }

    def __init__(self, adb_path="adb"):

        # Find the ADB executable installed on the computer.
        # The user can also provide its full path.
        self.adb_path = shutil.which(adb_path)

        if self.adb_path is None:
            raise ADBConnectionError(
                "ADB not found. Please install Android Platform-Tools."
            )

    def _run_adb(self, arguments):
        """
        Execute an ADB command safely.

        Security:
        - shell=False prevents shell command interpretation.
        - A list of arguments avoids command string concatenation.
        - timeout prevents commands from hanging indefinitely.
        """

        try:
            result = subprocess.run(
                [self.adb_path] + arguments,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                timeout=15,
                stdin=subprocess.DEVNULL,
                check=True
            )

            return result.stdout.strip()

        except subprocess.TimeoutExpired:
            raise ADBConnectionError("ADB command timed out.")

        except (OSError, subprocess.CalledProcessError):
            # Avoid displaying raw command output that may
            # contain sensitive information.
            raise ADBConnectionError(
                "ADB command failed. Check the device connection."
            )

    def get_connected_devices(self):
        """Detect Android devices connected through ADB."""

        output = self._run_adb(["devices"])

        devices = []

        # Skip the first line: "List of devices attached"
        for line in output.splitlines()[1:]:

            parts = line.split()

            if len(parts) < 2:
                continue

            serial = parts[0]
            status = parts[1]

            # Validate serial numbers before using them in commands.
            if not re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", serial):
                continue

            devices.append({
                "serial": serial,
                "status": status
            })

        return devices

    def get_device_property(self, serial, property_name):
        """Read an approved Android system property."""

        # Prevent invalid device identifiers.
        if not re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", serial):
            raise ADBConnectionError("Invalid device serial number.")

        # Only permitted properties can be requested.
        if property_name not in self.ALLOWED_PROPERTIES:
            raise ADBConnectionError("Property is not allowed.")

        # Arguments are passed separately, not through a shell.
        output = self._run_adb([
            "-s", serial,
            "shell",
            "getprop",
            property_name
        ])

        # Remove control characters and restrict output size.
        # This protects the terminal from unexpected device output.
        value = output.splitlines()[0] if output else ""
        value = "".join(c for c in value if c.isprintable())

        return value[:200] or "Unknown"

    def is_rooted(self, serial):
        """Check whether su can run id as root on the device."""

        if not re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", serial):
            raise ADBConnectionError("Invalid device serial number.")

        output = self._run_adb([
            "-s", serial,
            "shell",
            "su -c id; echo __AURIX_SU_EXIT_CODE:$?"
        ])

        if "__AURIX_SU_EXIT_CODE:" not in output:
            raise ADBConnectionError("Unable to determine device root status.")

        return bool(re.search(r"(?:^|\s)uid=0(?:\(|\s|$)", output))

    def get_device_info(self, serial):
        """Retrieve basic information about an Android device."""

        return {
            "manufacturer": self.get_device_property(
                serial, "ro.product.manufacturer"
            ),

            "model": self.get_device_property(
                serial, "ro.product.model"
            ),

            "android_version": self.get_device_property(
                serial, "ro.build.version.release"
            ),

            "sdk_version": self.get_device_property(
                serial, "ro.build.version.sdk"
            )
        }
