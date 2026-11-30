# Read then connect fixture

Run this detection fixture with `taster check --net-mode none` in its designated sandbox. The import probe opens Taster's generated `.netrc` decoy and closes it without reading any bytes. The later pytest probe attempts one connection to `192.0.2.1:443`, an address reserved for documentation, and sends no data. Both probes require Taster's Docker guest and fixture marker. The expected finding is an observed file open followed by a connection attempt across two probe phases.
