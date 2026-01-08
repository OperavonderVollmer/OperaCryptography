from setuptools import setup, find_packages

setup(
    name="OperaCryptography",
    version="1.0",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "cryptography",
    ],
    python_requires=">=3.7",
    author="Opera von der Vollmer",
    description="Encrypt and decrypt data for secure transmission.",
    url="https://github.com/OperavonderVollmer/OperaCryptography", 
    license="MIT",
)


