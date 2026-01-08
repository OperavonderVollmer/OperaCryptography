from abc import ABC, abstractmethod
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


class CryptoEngine(ABC):
    def __init__(self) -> None:
        pass
    @abstractmethod
    def encrypt(self, data: bytes) -> bytes:
        """
        Encrypts given data using the engine's encryption algorithm.

        Args:
            data (bytes): The data to be encrypted.

        Returns:
            bytes: The encrypted data.
        """
        raise NotImplementedError 
    @abstractmethod
    def decrypt(self, data: bytes) -> bytes:        
        """
        Decrypts given data using the engine's decryption algorithm.

        Args:
            data (bytes): The data to be decrypted.

        Returns:
            bytes: The decrypted data.
        """
        raise NotImplementedError 
    @abstractmethod
    def decrypt_with_key(self, key, data: bytes) -> bytes:
        """
        Decrypts given data using the provided key.

        Args:
            key: The key to be used for decryption.
            data (bytes): The data to be decrypted.

        Returns:
            bytes: The decrypted data.
        """
        raise NotImplementedError

class SymmetricCryptoEngine(CryptoEngine):
    
    def __init__(self) -> None:
        self.key = Fernet.generate_key()
        self.cipher = Fernet(self.key)

    def encrypt(self, data: bytes) -> bytes:

        return self.cipher.encrypt(data)
    
    def decrypt(self, data: bytes) -> bytes:

        return self.cipher.decrypt(data)
    
    def decrypt_with_key(self, key, data: bytes) -> bytes:

        cipher = Fernet(key)
        return cipher.decrypt(data)

class AsymmetricCryptoEngine(CryptoEngine):

    def __init__(self) -> None:
        self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )
        self.public_key = self.private_key.public_key()
            

    def encrypt(self, data: bytes) -> bytes:

        encrypted = self.public_key.encrypt(
             data, 
             padding.OAEP(
                 mgf=padding.MGF1(algorithm=hashes.SHA256()),
                 algorithm=hashes.SHA256(),
                 label=None
             )
        )
        return encrypted     
            
    def decrypt(self, data: bytes) -> bytes:       

        decrypted = self.private_key.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    
        return decrypted

    def decrypt_with_key(self, key, data: bytes) -> bytes:

        decrypted = key.decrypt(
                data,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )

        return decrypted

class HybridCryptoEngine(CryptoEngine):

    def __init__(self) -> None:
        self.symmetric_engine = SymmetricCryptoEngine()
        self.asymmetric_engine = AsymmetricCryptoEngine()
    def encrypt(self, data: bytes) -> bytes:
        symmetric_key = self.symmetric_engine.key
        encrypted_data = self.symmetric_engine.encrypt(data)
        encrypted_key = self.asymmetric_engine.encrypt(symmetric_key)

        key_len = len(encrypted_key).to_bytes(4, "big")
        return key_len + encrypted_key + encrypted_data


    def decrypt(self, data: bytes) -> bytes:
        key_len = int.from_bytes(data[:4], "big")

        encrypted_key = data[4:4 + key_len]
        encrypted_data = data[4 + key_len:]

        symmetric_key = self.asymmetric_engine.decrypt(encrypted_key)
        return self.symmetric_engine.decrypt_with_key(
            symmetric_key,
            encrypted_data
        )

    def decrypt_with_key(self, key, data: bytes) -> bytes:
        key_len = int.from_bytes(data[:4], "big")

        encrypted_key = data[4:4 + key_len]
        encrypted_data = data[4 + key_len:]

        symmetric_key = self.asymmetric_engine.decrypt_with_key(
            key,
            encrypted_key
        )
        return self.symmetric_engine.decrypt_with_key(
            symmetric_key,
            encrypted_data
        )
    

#TODO: Implement Hashing ABC class
#TODO: Digital Signatures ABC class