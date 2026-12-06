from django.dispatch import Signal
from .receivers import *
control_refresh = Signal()
connect_terminal = Signal()

connect_terminal.connect(init_tty)
