from setuptools import setup, find_packages

setup(
    name="xssion",
    version="4.0",
    scripts=["xssion.py"],
    packages=find_packages(),
    install_requires=["requests", "termcolor", "urllib3", "playwright"],
)
