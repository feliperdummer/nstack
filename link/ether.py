import struct
import zlib

MAC_MAX_INT = 0xFFFFFFFFFFFF
MAC_MIN_INT = 0x0

MIN_FRAME_SIZE = 64
MAX_FRAME_SIZE = 1518

MIN_DATA_SIZE = 46
MAX_DATA_SIZE = 1500

class Ethernet:
    """
    Implementação do Protocolo Ethernet

    Essa classe implementa o protocolo Ethernet de forma
    que é possível instanciar um objeto Python que tenha
    como atributos os 'Protected Fields' do Frame.

    Attributes
    ----------
    d_addr : str | int | bytes
        Endereço MAC destino. Pode ser uma string com ou
        sem ':', um valor binário ou um valor inteiro.
    s_addr : str | int | bytes
        Endereço MAC fonte. Pode ser uma string com ou
        sem ':', um valor binário ou um valor inteiro.
    length_type : int
        Valor inteiro que pode representar o tipo do
        pacote da camada superior (Ethertype) ou o
        tamanho do campo Data desse Frame.
    data : bytes
        Valor binário que será o campo Data do frame.
        Esse campo não é obrigatório e quando presente,
        deve seguir a 'network order' dos bytes, ou seja,
        big-endian.

    Methods
    -------
    pack()
        Empacota (e monta) o Frame Ethernet usando struct.
    quick_pack(d_addr, s_addr, length_type, data)
        Instancia um objeto Ethernet, empacota e monta o
        Frame Ethernet usando struct.
    """

    def __init__(self,
        d_addr:      str | int | bytes,
		s_addr:      str | int | bytes,
		length_type: int,
		*,
        data:        bytes=b''):
        """
        Parameters
        ----------
        d_addr : str | int | bytes
            Endereço MAC destino.
        s_addr : str | int | bytes
            Endereço MAC fonte.
        length_type : int
            EtherType ou Length.
        data : bytes, optional
            Payload do Frame.
        """

        d_addr = self._check_mac(d_addr)
        s_addr = self._check_mac(s_addr)

        if not d_addr or not s_addr:
            raise ValueError('MAC invalido')

        data, erro = self._check_data(data)
        if not data:
            raise ValueError(erro)

        self._d_addr = d_addr
        self._s_addr = s_addr
        self._length_type = length_type
        self._data = data

    @property
    def d_addr(self):
        """Endereço MAC destino."""
        return self._d_addr

    @d_addr.setter
    def d_addr(self, d_addr):
        d_addr = self._check_mac(d_addr)

        if not d_addr:
            raise ValueError('MAC invalido')

        self._d_addr = d_addr

    @property
    def s_addr(self):
        """Endereço MAC fonte."""
        return self._s_addr

    @s_addr.setter
    def s_addr(self, s_addr):
        s_addr = self._check_mac(s_addr)

        if not s_addr:
            raise ValueError('MAC invalido')

        self._s_addr = s_addr

    @property
    def length_type(self):
        """Ethertype / Length."""
        return self._length_type

    @length_type.setter
    def length_type(self, length_type):
        self._length_type = length_type

    @property
    def data(self):
        """Campo Data."""
        return self._data

    @data.setter
    def data(self, data: bytes=b''):
        data, erro = self._check_data(data)

        if not data:
            raise ValueError(erro)

        self._data = data

    def pack(self):
        """
        Monta e empacota o Frame Ethernet usando
        struct. Os atributos do objeto que chama
        o método são usados como campos.

        Returns
        -------
        pack_b : bytes
            Frame Ethernet em formato binário bruto.
        """

        protected_fields_b = struct.pack('!6s6sH',
            bytes.fromhex(self._d_addr),
            bytes.fromhex(self._s_addr),
            self._length_type
        )
        protected_fields_b += self._data

        fcs_32 = zlib.crc32(protected_fields_b)

        pack_b = (
            protected_fields_b +
            fcs_32.to_bytes(length=4, byteorder='big')
        )

        return pack_b

    @classmethod
    def quick_pack(cls,
            d_addr: str | int | bytes,
            s_addr: str | int | bytes,
            length_type: int,
            *,
            data: bytes=b''):
        """
        Monta e empacota o Frame Ethernet usando
        struct. Aqui os argumentos da função são
        usados como atributos do objeto Ethernet
        que é usado para empacotar o Frame.

        Parameters
        ----------
        d_addr : str | int | bytes
            Endereço MAC destino.
        s_addr : str | int | bytes
            Endereço MAC fonte.
        length_type : int
            Ethertype / Length.
        data : bytes
            Campo data do pacote. Deve estar em formato
            binário e byteorder 'big-endian'

        Returns
        -------
         : bytes
            Frame Ethernet em formato binário bruto.
        """

        return cls(d_addr, s_addr, length_type, data=data).pack()

    @staticmethod
    def _check_mac_str(mac_str: str):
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

    @staticmethod
    def _check_mac_int(mac_int: int):
        """Valida o MAC inteiro

        Parameters
        ----------
        mac_int : int
            Valor inteiro MAC.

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

    @staticmethod
    def _check_mac_bytes(mac_bytes: bytes):
        """Valida o MAC binário

        Parameters
        ----------
        mac_bytes : bytes
            Bytes-like object que é o MAC

        Returns
        -------
         : None
            Em caso de valor inválido
        mac_str : str
            String MAC (sem ':') válida
        """
        if len(mac_bytes) != 6:
            return None

        mac_int = int.from_bytes(mac_bytes)

        return Ethernet._check_mac_int(mac_int)

    @staticmethod
    def _check_mac(mac: str | int | bytes):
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
            return Ethernet._check_mac_str(mac)
        if isinstance(mac, int):
            return Ethernet._check_mac_int(mac)
        if isinstance(mac, bytes):
            return Ethernet._check_mac_bytes(mac)

    @staticmethod
    def _check_data(data: bytes = b''):
        """Valida o campo Data

        Parameters
        ----------
        data : bytes, optional
            Payload do Frame Ethernet

        Returns
        -------
        (data, erros) : tuple
            Tupla contendo o payload em caso de sucesso
            e mensagem de erro em caso de erro
        """
        if len(data) > 1500:
            return (None, 'data > 1500 B')
        elif len(data) < 46:
            data += (46-len(data)) * b'\x00'

        return (data, None)
