import sys; sys.path.append('../..')

import struct
import zlib

from nstack.utils import utils

MIN_FRAME_SIZE = 64
MAX_FRAME_SIZE = 1518

MIN_DATA_SIZE = 46
MAX_DATA_SIZE = 1500

# tem uma coisa que talvez eu vou ter que cuidar no futuro:
# eu ainda nao sei se o SO tira o FCS na hora que recebe
# um frame Ethernet. Dito isso, eu nao cuido disso nos
# metodos unpack atuais. Talvez eu vá ter que tirá-los
# também. Seria fácil, é só olhar a partir do fim da
# sequencia de bytes e contar 4 bytes. Assim, eu apenas
# descarto essa parte do frame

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

        self.d_addr = d_addr
        self.s_addr = s_addr
        self.length_type = length_type
        self.data = data

    @property
    def d_addr(self):
        """Endereço MAC destino."""
        return self._d_addr

    @d_addr.setter
    def d_addr(self, d_addr):
        d_addr = utils.check_mac(d_addr)

        if not d_addr:
            raise ValueError('MAC invalido')

        self._d_addr = d_addr

    @property
    def s_addr(self):
        """Endereço MAC fonte."""
        return self._s_addr

    @s_addr.setter
    def s_addr(self, s_addr):
        s_addr = utils.check_mac(s_addr)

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

    @classmethod
    def unpack(cls, data: bytes, *, mac_type='b'):
        """
        Desempacota dados binários para uma tupla contendo
        os 'protected fields' do pacote ethernet e o restan-
        te dos bytes que sobram dos dados recebidos

        Parameters
        ----------
        data : bytes
            Dados binários brutos que serão convertidos.
        mac_type : str, optional
            Opcão que permite escolher o formato do MAC
            que voltará na tupla. Caso seja 'b', padrão,
            voltará como um objeto do tipo bytes. Caso
            seja 's', string, voltará como uma string sem
            ':'. Por último, caso seja 'i', inteiro, volta-
            rá como um valor inteiro

        Raises
        ------
        ValueError
            caso os dados binários não tenham tamanho mínimo
            de 14 bytes (d_addr+s_addr+type_length)

        Returns
        -------
         : tuple
            Tupla contendo os campos D_ADDR, S_ADDR e TYPE/LENGTH
            do frame ethernet, mais os dados binários que repre-
            sentam o payload do frame ethernet.
        """

        if len(data) < 14:
            raise ValueError('tamanho minimo data -> 14B')

        ether_header = struct.unpack('!6s6sH', data[:14])

        d_addr, s_addr, length_type = ether_header

        match mac_type:
            case 's':
                d_addr = utils.check_mac_bytes(d_addr)
                s_addr = utils.check_mac_bytes(s_addr)
            case 'i':
                d_addr = int.from_bytes(d_addr)
                s_addr = int.from_bytes(s_addr)

        return (d_addr, s_addr, length_type, data[14:])

    @classmethod
    def unpack_to_ether(cls, data: bytes):
        """
        Desempacota dados binários brutos para um
        objeto do tipo Ethernet.

        Parameters
        ----------
        data : bytes
            Dados binários brutos que serão convertidos.

        Returns
        -------
         : Ethernet
            Objeto do tipo Ethernet que contém os atributos
            d_addr, s_addr e type_length preenchidos com os
            dados extraídos da sequência de bytes recebida
            como argumento. Além disso, os dados restantes
            que seriam o payload do frame ethernet são ar-
            mazenados no atributo data do objeto.
        """

        d_addr, s_addr, type_length, rest = Ethernet.unpack(data)

        return cls(d_addr, s_addr, type_length, data=rest)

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
