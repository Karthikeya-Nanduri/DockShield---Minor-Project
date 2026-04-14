from setuptools import setup, find_packages

setup(
    name="dockshield",
    version="2.0.0",
    description="Container Configuration Security Analyzer",
    py_modules=["dockshield"],
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "dockshield=dockshield:main",
        ]
    },
    install_requires=[
        "colorama",
        "pyyaml",
        "jinja2"
    ],
    python_requires=">=3.7",
)
