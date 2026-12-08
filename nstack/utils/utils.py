MAC_MAX_INT = 0xFFFFFFFFFFFF
MAC_MIN_INT = 0x0

IP_MAX_LEN = 15
IP_MIN_LEN = 7

def check_mac_str(mac_str: str):
        """Valida a string MAC

        Parameters
        ----------
        mac_str : str
            String MAC.

        Returns
        -------
         : None
            Em caso de String inválida
        mac_str : str
            String MAC (sem ':') válida.
        """

        mac_str = mac_str.replace(':', '')

        if len(mac_str) != 12:
            return None

        for c in mac_str:
            ascii = ord(c)

            if (not 48 <= ascii <= 57 and
                    not 65 <= ascii <= 70 and
                    not 97 <= ascii <= 102):
                return None

        return mac_str

def check_mac_int(mac_int: int):
        """Valida o MAC inteiro

        Parameters
        ----------
        mac_int : int
            Valor inteiro MAC;

        Returns
        -------
         : None
            Em caso de valor inválido
        mac_str : str
            String MAC (sem ':') válida
        """

        if not MAC_MIN_INT <= mac_int <= MAC_MAX_INT:
            return None

        mac_str = f'{mac_int:012x}'

        return mac_str

def check_mac_bytes(mac_bytes: bytes):
        """Valida o MAC binário

        Parameters
        ----------
         : None
            Bytes-like object que é o MAC

        Returns
        -------
         ; None
            Em caso de valor inválido
        mac_str : str
            String MAC (sem ':') válida
        """

        if len(mac_bytes) != 6:
            return None

        mac_int = int.from_bytes(mac_bytes)

        return check_mac_int(mac_int)

def check_mac(mac: str | int | bytes):
        """
        Decide qual método de validação usar com
        base no tipo do objeto MAC

        Parameters
        ----------
        mac : str | int | bytes
            MAC a ser validado

        Returns
        -------
         : None
            Em caso de valor inválido
        mac_str : str
            String MAC (sem ':') válida
        """

        if isinstance(mac, str):
            return check_mac_str(mac)
        if isinstance(mac, int):
            return check_mac_int(mac)
        if isinstance(mac, bytes):
            return check_mac_bytes(mac)

def check_ip(ip_str: str):
    if not IP_MIN_LEN <= len(ip_str) <= IP_MAX_LEN:
        return None

    octets = [
        x for x in [int(s) for s in ip_str.split('.')] if
            0 <= x <= 255
    ]

    if len(octets) != 4:
        return None

    return ip_str
