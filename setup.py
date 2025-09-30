"""
File setup untuk Security Network
Memungkinkan instalasi sebagai package Python
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="security-network",
    version="1.0.0",
    author="Security Network Team",
    author_email="info@securitynetwork.io",
    description="Security Gateway Appliance for SMEs",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourorganization/security-network",
    packages=find_packages(where="src", include=["security_network", "security_network.*"]),
    package_dir={"": "src"},
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "security-network=security_network.main:main",
        ],
    },
    include_package_data=True,
    zip_safe=False,
)