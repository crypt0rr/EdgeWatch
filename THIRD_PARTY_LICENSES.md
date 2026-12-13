# Third-party license notices

EdgeWatch bundles the following scanner binary in its container image:

* **Naabu v2.8.0** — Copyright (c) 2021 ProjectDiscovery, Inc., licensed under
  the MIT License. Source: <https://github.com/projectdiscovery/naabu/tree/v2.8.0>.
  The image is built from immutable commit
  `aab9daa290b5ffe992206c8ad0c9b99ffa5487bf`, and the Docker build verifies
  that the release tag resolves to this commit.

The image also installs the distribution-provided **Nmap** and
**nmap-scripts** packages. Their copyright and license notices are retained by
the Alpine packages in the final image. EdgeWatch invokes both binaries
directly with fixed executables; their updaters and configuration-file loading
are disabled by the application.
