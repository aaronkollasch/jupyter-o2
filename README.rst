===========
Jupyter-O2
===========

|PyPI version| |PyPI pyversions| |PyPI license|

.. |PyPI version| image:: https://img.shields.io/pypi/v/jupyter-o2.svg
   :target: https://pypi.python.org/pypi/jupyter-o2/

.. |PyPI pyversions| image:: https://img.shields.io/pypi/pyversions/jupyter-o2.svg
   :target: https://pypi.python.org/pypi/jupyter-o2/

.. |PyPI license| image:: https://img.shields.io/pypi/l/jupyter-o2.svg
   :target: https://pypi.python.org/pypi/jupyter-o2/

Jupyter-O2 is a command-line tool that remotely runs Jupyter on
Orchestra 2 (O2), an HPC cluster managed by the HMS Research Computing group.

Installation
============
1. Set up Jupyter on O2
-----------------------
Log in to O2 and create a virtual environment with Jupyter in your home directory
(skip this if ``~/jupytervenv`` already exists and was built with python 3.13.1):

.. code-block:: bash

    srun --pty -p interactive -t 1:00:00 -c 1 --mem=2G /bin/bash
    module load gcc/14.2.0 python/3.13.1
    python3 -m venv --clear ~/jupytervenv
    source ~/jupytervenv/bin/activate
    pip install --upgrade pip
    pip install jupyterlab notebook

An environment built with an older O2 python module (e.g. ``python/3.7.4``) will no longer
work and must be rebuilt as above. Always load the modules before activating the environment.

See also the `O2 wiki's procedure <https://wiki.rc.hms.harvard.edu/display/O2/Jupyter+on+O2>`_.

2. Install Jupyter-O2 on your local machine
-------------------------------------------
On a Mac, first install `XQuartz <https://www.xquartz.org/>`_ (needed for X11 forwarding),
then log out and back in.

Install Jupyter-O2 (requires python 3.8+ locally). The recommended way is
`pipx <https://pipx.pypa.io/>`_, which works with Homebrew Python:

.. code-block:: bash

    brew install pipx
    pipx ensurepath          # then open a new terminal
    pipx install git+https://github.com/ld32/jupyter-o2.git

``brew install pipx`` requires `Homebrew <https://brew.sh/>`_.
To check whether you have Homebrew, and whether your ``python3`` comes from it, run:

.. code-block:: bash

    brew --version       # "command not found" means Homebrew is not installed
    which python3        # a path under /opt/homebrew or /usr/local/Cellar means Homebrew Python

 On a Mac without Homebrew,
install pipx with ``python3 -m pip install --user pipx`` and run ``python3 -m pipx ensurepath``
instead (``python3`` comes from python.org or the Xcode Command Line Tools,
``xcode-select --install``).

Alternatively, install into a virtual environment, which works with any python 3.8+ on any Mac:

.. code-block:: bash

    python3 -m venv ~/.venvs/jupyter-o2
    ~/.venvs/jupyter-o2/bin/pip install git+https://github.com/ld32/jupyter-o2.git
    # then run ~/.venvs/jupyter-o2/bin/jupyter-o2, or add that bin folder to your PATH

Note: ``pip install --user`` fails on Homebrew Python with ``externally-managed-environment``;
use one of the methods above instead.

3. Configure
------------
Generate the config file:

.. code-block:: bash

    jupyter-o2 --generate-config

Open the printed ``jupyter-o2.cfg`` and set ``DEFAULT_USER`` to your HMS ID.
The default ``INIT_JUPYTER_COMMANDS`` are:

.. code-block:: ini

    INIT_JUPYTER_COMMANDS =
        module load gcc/14.2.0 python/3.13.1
        source jupytervenv/bin/activate

If you have an older ``jupyter-o2.cfg`` (see ``jupyter-o2 --paths``), update its ``module load`` line
to ``gcc/14.2.0 python/3.13.1``.

For more info on setting up Jupyter and troubleshooting Jupyter-O2, see the `jupyter-o2 tips`_.

.. _jupyter-o2 tips: https://github.com/aaronkollasch/jupyter-o2/blob/master/jupyter_o2_tips.rst

Requirements and compatibility
------------------------------
* python 3.8+ (local machine); python/3.13.1 module on O2
* pexpect 4.5+
* POSIX: Jupyter-O2 requires a POSIX environment such as macOS or Linux.
  If you have a Windows machine, you can try using `WSL2`_

.. _WSL2: https://github.com/aaronkollasch/jupyter-o2/blob/master/jupyter_o2_tips.rst#run-on-windows-using-wsl2

Usage
=====
Jupyter-O2 should be run locally using the following command format:

.. code-block:: bash

    jupyter-o2 [subcommand]

Examples: ``jupyter-o2 notebook`` or ``jupyter-o2 lab``
(try `JupyterLab <https://github.com/jupyterlab/jupyterlab>`__!)

This will automate the "Opening a Notebook" procedure
on the `O2 wiki <https://wiki.rc.hms.harvard.edu/display/O2/Jupyter+on+O2>`_.

Note that if Jupyter is installed on your machine, Jupyter-O2 can also be run as a Jupyter subcommand:

.. code-block:: bash

    jupyter o2 lab

For info on the Jupyter-O2 command-line options, use ``jupyter-o2 --help``.

Two-factor authentication
-------------------------
Jupyter-O2 detects the Duo two-factor authentication prompt and
requests a Duo push by default (code 1).
To send a pre-generated code, use the argument ``--2fa-code <code>``,
replacing ``<code>`` with your code.

*Experimental: use* ``--2fa-code interact`` *to interactively respond to the Duo prompt.
This allows you to request a phone or text push and enter the code you receive.*
