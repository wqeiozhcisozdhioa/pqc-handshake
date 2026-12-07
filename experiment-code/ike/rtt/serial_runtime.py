"""Public lab address configuration for the network-condition module."""
import os
HOSTS = (os.getenv("LAB_INITIATOR", "192.0.2.129"), os.getenv("LAB_RESPONDER", "192.0.2.130"))
