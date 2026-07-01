from setuptools import setup, find_packages

setup(
    name="cyber-security-tool",
    version="1.0.0",
    description="Advanced Cyber Security Testing Tool",
    author="Aditiya Subakti",
    author_email="your.email@example.com",
    url="https://github.com/aditiyasubakti/CySec-tool",
    packages=find_packages(),
    install_requires=[
        "PyYAML>=6.0.1",
        "certifi>=2024.0.0",
    ],
    entry_points={
        "console_scripts": [
            "cyber-tool=vuln:main",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
)
