from setuptools import find_packages, setup


setup(
    name="xssion",
    version="4.1.0",
    description="Scope-aware XSS testing and reporting for authorized assessments",
    py_modules=["xssion"],
    packages=find_packages(),
    python_requires=">=3.6",
    install_requires=["requests>=2.25", "termcolor>=1.1"],
    extras_require={
        "confirm": ["playwright>=1.30"],
    },
    entry_points={
        "console_scripts": ["xssion=xssion:main"],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.6",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
    ],
)
