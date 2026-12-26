# The build script supplies the already stripped .deb payload and version.
%global debug_package %{nil}
%global __brp_strip %{nil}
%global __brp_strip_comment_note %{nil}
Name: deelpe
Version: %{agent_version}
Release: %{agent_release}%{?dist}
Summary: DLPrevent Linux agent
License: Apache-2.0
Source0: deelpe
Source1: deelpe.service
Source2: INSTALL.md
Requires: iproute, nftables, sqlite-libs
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
Detect movement of protected files and report to a DLPrevent server.

%install
install -Dm755 %{SOURCE0} %{buildroot}%{_bindir}/deelpe
install -Dm644 %{SOURCE1} %{buildroot}/usr/lib/systemd/system/deelpe.service
install -Dm644 %{SOURCE2} %{buildroot}%{_docdir}/deelpe/INSTALL.md
install -dm700 %{buildroot}/etc/deelpe %{buildroot}/var/lib/deelpe

%pre
if [ "$1" -gt 1 ]; then
    # Under tamper protection only with a release. An agent from before that
    # does not know the command and ends with another number.
    if [ -x %{_bindir}/deelpe ]; then
        rc=0; %{_bindir}/deelpe protection check || rc=$?
        [ "$rc" -ne 10 ] || exit 1
    fi
fi

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$1" -eq 1 ]; then
        systemctl enable --now deelpe.service
    else
        systemctl try-restart deelpe.service
    fi
fi

%preun
if [ "$1" -eq 0 ]; then
    # Under tamper protection only with a release. An agent from before that
    # does not know the command and ends with another number.
    if [ -x %{_bindir}/deelpe ]; then
        rc=0; %{_bindir}/deelpe protection check || rc=$?
        [ "$rc" -ne 10 ] || exit 1
    fi
fi
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now deelpe.service
fi

%postun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%files
%{_bindir}/deelpe
/usr/lib/systemd/system/deelpe.service
%doc %{_docdir}/deelpe/INSTALL.md
%dir %attr(0700,root,root) /etc/deelpe
%dir %attr(0700,root,root) /var/lib/deelpe
