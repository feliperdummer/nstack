import sys; sys.path.append('../..')

import struct
import socket

from nstack.utils import utils

class Arp:
    """
    Implementação do protocol ARP (Address Resolution Protocol)

    Essa classe implementa o protocolo ARP de forma que é pos-
    sível instanciar um objeto Python que tenha como atributos
    os campos presentes no pacote ARP

    Attributes
    ----------
    h_type : int
        Hardware Type. Indica o protocolo da camada de enlace;
        no caso de Ethernet, esse valor deve ser 1.
    p_type : int
        Protocol Type. Indica o protocolo da camada de rede;
        no caso de IPv4, esse valor 0x800 (2048 b10)
    h_length : int
        Hardware Length. Tamanho em bytes do endereço MAC,
        6 bytes.
    p_length : int
        Protocol Length. Tamanho em bytes do endereço IP,
        4 bytes.
    operation : int
        Operação. 1 para ARP request; 2 para ARP reply.
    s_haddr : str | int | bytes
        Sender Hardware Address. Endereço MAC do remeten-
        te da mensagem. No envio de um ARP request, indi-
        o MAC de quem quer saber outro MAC; no ARP reply,
        indica o MAC de quem estava sendo procurado.
    s_paddr : str
        Sender Protocol Address. Endereço IPv4 do remetente.
    t_haddr : str | int | bytes
        Target Hardware Address. Endereço MAC do destinatário
        do pacote. No envio de um ARP request, como ainda não
        se sabe o MAC procurado, esse campo é composto pelo va-
        lor 00:00:00:00:00:00. No envio de um ARP reply, é o 
        MAC do primeiro remetente.
    t_paddr : str
        Target Protocol Address. Endereço IPv4 do destinatário.
    
    Methods
    -------
    pack()
        Empacota (e monta) o pacote ARP usando struct.
    quick_pack(params...)
        Instancia um objeto do tipo Arp, empacota e monta
        o pacote ARP usando struct.
    unpack(data, mac_type, ip_type)
        Desempacota os 28 bytes passados como argumento no
        parâmetro data. As variáveis mac_type e ip_type são
        opcionais e determinam qual será o formato dos en-
        dereços MAC e IP na resposta (string, inteiro ou bi-
        nário).
    unpack_to_arp(data)
        Desempacota os 28 bytes passados como argumento no 
        parâmetro data e instancia um objeto do tipo Arp 
        contendo os valores extraídos dos campos do pacote.
    """

    def __init__(self,
            h_type:    int,
            p_type:    int,
            h_length:  int,
            p_length:  int,
            operation: int,
            s_haddr:   str | int | bytes,
            s_paddr:   str,
            t_haddr:   str | int | bytes,
            t_paddr:   str):
        """
        Parameters
        ----------
        h_type : int
            Hardware Type. Ethernet = 1.
        p_type : int 
            Protocol Type. IPv4 = 0x800 (2048 b10).
        h_length : int
            Tamanho em bytes do endereço MAC.
        p_length : int
            Tamanho em bytes do endereço IP.
        operation: int
            Operação a ser realizada.
        s_haddr : str | int | bytes
            Sender Hardware Address. Endereço MAC
            do remetente.
        s_paddr : str
            Sender Protocol Address. Endereço IP
            do remetente.
        t_haddr : str | int | bytes
            Target Hardware Address. Endereço MAC
            do destinatário.
        t_paddr
            Target Protocol Address. Endereço IP
            do destinatário.
        """

        self.h_type = h_type
        self.p_type = p_type
        self.h_length = h_length
        self.p_length = p_length
        self.operation = operation
        self.s_haddr = s_haddr
        self.s_paddr = s_paddr
        self.t_haddr = t_haddr
        self.t_paddr = t_paddr

    @property
    def h_type(self):
        """Hardware Type.
        
        Para Ethernet, deve ser 1.
        """

        return self._h_type

    @h_type.setter
    def h_type(self, h_type: int):
        if h_type < 0:
            raise ValueError('Hardware Type deve ser > 0')

        self._h_type = h_type

    @property
    def p_type(self):
        """Protocol Type.

        Para IPv4, deve ser 0x800 (2048 b10).
        """

        return self._p_type

    @p_type.setter
    def p_type(self, p_type: int):
        if p_type < 0:
            raise ValueError('Protocol Type deve ser > 0')

        self._p_type = p_type

    @property
    def h_length(self):
        """Hardware Length.
        
        Para Ethernet, deve ser 6.
        """

        return self._h_length

    @h_length.setter
    def h_length(self, h_length: int):
        if h_length < 0:
            raise ValueError('Hardware Length deve ser >= 0')

        self._h_length = h_length

    @property
    def p_length(self):
        """Protocol Length.

        Para IPv4, deve ser 4.
        """
        return self._p_length

    @p_length.setter
    def p_length(self, p_length: int):
        if p_length < 0:
            raise ValueError('Protocol Length deve ser >= 0')

        self._p_length = p_length

    @property
    def operation(self):
        """Operation.

        1 : ARP request
        2 : ARP reply
        3 : RARP request
        4 : RARP reply
        """
        return self._operation

    @operation.setter
    def operation(self, operation: int):
        if not (1 <= operation <= 4):
            raise ValueError('Operação deve ser 1 ou 2 (ARP); 3 ou 4 (RARP)')

        self._operation = operation

    @property
    def s_haddr(self):
        """Sender Hardware Address.

        Endereço MAC (ex.: 00:00:00:00:00:00) do remetente.
        """
        return self._s_haddr

    @s_haddr.setter
    def s_haddr(self, s_haddr: str | int | bytes):
        s_haddr = utils.check_mac(s_haddr)

        if not s_haddr:
            raise ValueError('Source Hardware inválido')

        self._s_haddr = s_haddr

    @property
    def s_paddr(self):
        """Sender Protocol Address.
        
        Endereço IPv4 (ex.: 192.168.0.2) do remetente.
        """
        return self._s_paddr

    @s_paddr.setter
    def s_paddr(self, s_paddr: str):
        s_paddr = utils.check_ip(s_paddr)

        if not s_paddr:
            raise ValueError('Source IP inválido')

        self._s_paddr = s_paddr

    @property
    def t_haddr(self):
        """Target Hardware Address.
        
        Endereço MAC (ex.: 00:00:00:00:00:00) do destinatário.
        """
        return self._t_haddr

    @t_haddr.setter
    def t_haddr(self, t_haddr: str | int | bytes):
        t_haddr = utils.check_mac(t_haddr)

        if not t_haddr:
            raise ValueError('Target MAC inválido')

        self._t_haddr = t_haddr

    @property
    def t_paddr(self):
        """Target Protocol Address.
        
        Endereço IPv4 (ex.: 192.168.0.2) do destinatário
        """
        return self._t_paddr

    @t_paddr.setter
    def t_paddr(self, t_paddr: str):
        t_paddr = utils.check_ip(t_paddr)

        if not t_paddr:
            raise ValueError('Target IP inválido')

        self._t_paddr = t_paddr

    def pack(self):
        """
        Monta e empacota o pacote ARP usando struct.
        Os atributos do objeto que invoca o método são
        usados como campos do pacote.

        Returns
        -------
         : bytes
            Pacote ARP em formato binário bruto com ordem
            dos bytes em Network Order (Big-endian).
        """

        return struct.pack(
            '!HHBBH6s4s6s4s',
            self.h_type, self.p_type,
            self.h_length, self.p_length, self.operation,
            bytes.fromhex(self.s_haddr), socket.inet_aton(self.s_paddr),
            bytes.fromhex(self.t_haddr), socket.inet_aton(self.t_paddr)
        )

    @classmethod
    def quick_pack(cls,
            h_type:    int,
            p_type:    int,
            h_length:  int,
            p_length:  int,
            operation: int,
            s_haddr:   str | int | bytes,
            s_paddr:   str,
            t_haddr:   str | int | bytes,
            t_paddr:   str):
        """
        Monta e empacota o pacote ARP usando struct. Aqui 
        os argumentos passados pra função são usados para
        preencher os campos do pacote ARP.

        Parameters
        ----------
        h_type : int
            Hardware Type.
        p_type : int
            Protocol Type.
        h_length : int
            Hardware Length.
        p_length : int
            Protocol Length.
        operation : int
            Operation.
        s_haddr : str | int | bytes
            Sender Hardware Address.
        s_paddr : str
            Sender Protocol Address.
        t_haddr : str | int | bytes
            Target Hardware Address.
        t_paddr : str
            Target Protocol Address.

        Returns
        -------
         : bytes
            Pacote ARP em formato binário com a forma dos bytes
            sendo Network Order (Big-endian).
        """

        return cls(h_type, p_type, h_length, p_length, operation,
                   s_haddr, s_paddr, t_haddr, t_paddr).pack()
    
    @classmethod
    def unpack(cls, data: bytes, *, mac_type='b', ip_type='b'):
        """
        Desempacota dados em formato binário para uma tupla
        contendo os campos do pacote ARP

        Parameters
        ----------
        data : bytes
            Dados em formato binário que serão convertidos
        mac_type : str, optional
            Opção que permite escolher o tipo de dado do 
            MAC que voltará na tupla. Caso seja 'b', padrão,
            voltará como um objeto do tipo bytes. Caso seja
            's', string, voltará como uma string sem ':'. Ca-
            so seja 'i', inteiro, voltará como um valor inteiro.
        ip_type : str, optional
            Mesma coisa que mac_type, com diferença que as re-
            gras são aplicadas para um endereço IP e quando 
            a opção 's' é escolhida, os octetos do endereço
            IP são divididos por um caractere '.'.

        Raises
        ------
        ValueError
            Caso o comprimento dos bytes passados como argumento
            não correspodam ao tamanho padrão do pacote ARP.

        Returns
        -------
         : tuple
            Tupla contendo os campos do pacote ARP.
        """

        if len(data) != 28:
            raise ValueError('ARP packet size -> 28B')

        arp_packet = struct.unpack('!HHBBH6s4s6s4s', data)

        s_haddr, s_paddr = arp_packet[5:7]
        t_haddr, t_paddr = arp_packet[7:]

        match mac_type:
            case 's':
                s_haddr = utils.check_mac(s_haddr)
                t_haddr = utils.check_mac(t_haddr)
            case 'i':
                s_haddr = int.from_bytes(s_haddr)
                t_haddr = int.from_bytes(t_haddr)

        match ip_type:
            case 's':
                s_paddr = socket.inet_ntoa(s_paddr)
                t_paddr = socket.inet_ntoa(t_paddr)
            case 'i':
                s_paddr = int.from_bytes(s_paddr)
                t_paddr = int.from_bytes(t_paddr)

        return arp_packet[:5] + (s_haddr, s_paddr, t_haddr, t_paddr)
    
    @classmethod
    def unpack_to_arp(cls, data: bytes):
        """
        Desempacota os dados em formato binário para um
        objeto do tipo Arp

        Parameters
        ----------
        data : bytes
            Dados em formato binário que serão convertidos

        Returns
        -------
         : Arp
            Objeto do tipo Arp que contém os campos presen-
            tes em um pacote ARP padrão.
        """

        arp_packet = Arp.unpack(data)

        return cls(arp_packet[0], arp_packet[1],    arp_packet[2],
                   arp_packet[3], arp_packet[4],    arp_packet[5],
                   socket.inet_ntoa(arp_packet[6]), arp_packet[7], 
                   socket.inet_ntoa(arp_packet[8]))
