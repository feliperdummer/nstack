import sys; sys.path.append('../..')

import arp

class Rarp(arp.Arp):
    """
    Implementação do Protocolo Reverse Address Resolution Protocol

    Essa classe implementa o protocolo RARP de forma que é possível
    instanciar um objeto python que tenha como atributos os campos
    presentes no pacote RARP.

    Pela semelhança com o protocolo ARP, essa classe apenas herda
    os atributos e métodos definidos na classe arp.Arp.

    Methods
    -------
    unpack_to_rarp(data)
        Desempacota os 28 bytes passados como argumento no 
        parâmetro data e instancia um objeto do tipo Rarp
        contendo os valores extraídos dos campos do pacote.
    """


    @classmethod
    def unpack_to_rarp(cls, data: bytes):
        return super().unpack_to_arp(data)
