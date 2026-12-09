import sys; sys.path.append('../..')

import struct
import socket

import arp
from nstack.utils import utils

class Rarp(arp.Arp):
    
    @classmethod
    def unpack_to_rarp(cls, data: bytes):
        return super().unpack_to_arp(data)
