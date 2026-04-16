from setuptools import setup, find_packages

setup(
    name="aegis",
    version="0.2.0",
    description="AEGIS — AI-Enabled Governance for Infrastructure Security",
    packages=find_packages(),
    package_data={
        "aegis": [
            "samples/*.yaml",
        ],
    },
    python_requires=">=3.10",
    install_requires=[
        "anthropic>=0.40.0",
        "ollama>=0.4.0",
        "python-dotenv>=1.0.0",
        "rich>=13.0.0",
        "prompt_toolkit>=3.0.0",
        "requests>=2.31.0",
        "openai>=1.0.0",
        "pyyaml>=6.0",
        "fastapi>=0.111.0",
        "uvicorn>=0.30.0",
    ],
    entry_points={
        "console_scripts": [
            "aegis=aegis.cli:main",
        ]
    },
)
