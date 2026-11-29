// Integration: pf_ssh_testserver.exe starts, reports a port and a host fingerprint, and what
// answers on that port is an SSH server (RFC 4253 4.2: it sends "SSH-2.0-" first). Every
// other SSH test leans on this server; this is the row that says the server itself works.

#include "ssh_test_server.h"
#include "tcp_client.h"
#include "test_support.h"

#include <string>

int wmain(int argc, wchar_t** argv) {
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    CHECK_MSG(argc == 2, "usage: test_ssh_server_smoke <pf_ssh_testserver.exe>");
    if (argc != 2) return pf_test::TestExitCode();

    pf_test::SshTestServer srv;
    CHECK(srv.Start(argv[1], L"--password pw"));
    CHECK(srv.port > 0);
    CHECK_MSG(srv.fingerprint.rfind("SHA256:", 0) == 0, "a SHA256 host fingerprint");
    CHECK_MSG(srv.clientKey.find("BEGIN OPENSSH PRIVATE KEY") != std::string::npos, "an OpenSSH client key");
    CHECK_MSG(srv.clientKeyEncrypted != srv.clientKey, "the encrypted key differs from the plain one");

    pf::UniqueSocket c = pf_test::Connect(srv.port);
    CHECK(c.valid());
    std::string banner;
    CHECK(pf_test::RecvExactly(c.get(), 8, &banner));
    CHECK_EQ(banner, std::string("SSH-2.0-"));

    // The banner comes before any key is used, so it alone does not show the server can
    // handshake. Finish the identification exchange and read the server's first binary packet
    // (RFC 4253 6): uint32 length, byte padding length, then the payload, which must be
    // KEXINIT (20) offering an ed25519 host key -- the key the fingerprint above names.
    std::string rest;
    std::string ch;
    while (rest.size() < 255 && pf_test::RecvExactly(c.get(), 1, &ch)) {
        rest += ch;
        if (ch == "\n") break;
    }
    CHECK_MSG(!rest.empty() && rest.back() == '\n', "the server's identification line ends");
    CHECK(pf_test::SendAll(c.get(), "SSH-2.0-pf_test\r\n"));
    std::string head;
    CHECK(pf_test::RecvExactly(c.get(), 6, &head));
    if (head.size() == 6) {
        CHECK_MSG(static_cast<unsigned char>(head[5]) == 20, "the server's first packet is KEXINIT");
        const size_t len = (static_cast<size_t>(static_cast<unsigned char>(head[0])) << 24) |
                           (static_cast<size_t>(static_cast<unsigned char>(head[1])) << 16) |
                           (static_cast<size_t>(static_cast<unsigned char>(head[2])) << 8) |
                           static_cast<size_t>(static_cast<unsigned char>(head[3]));
        std::string body;
        CHECK(len > 2 && len < 35000 && pf_test::RecvExactly(c.get(), len - 2, &body));
        // body: cookie[16], name-list kex_algorithms, name-list server_host_key_algorithms, ...
        std::string hostKeyAlgs;
        size_t off = 16;
        for (int list = 0; list < 2 && off + 4 <= body.size(); ++list) {
            const size_t n = (static_cast<size_t>(static_cast<unsigned char>(body[off])) << 24) |
                             (static_cast<size_t>(static_cast<unsigned char>(body[off + 1])) << 16) |
                             (static_cast<size_t>(static_cast<unsigned char>(body[off + 2])) << 8) |
                             static_cast<size_t>(static_cast<unsigned char>(body[off + 3]));
            off += 4;
            if (off + n > body.size()) break;
            if (list == 1) hostKeyAlgs = body.substr(off, n);
            off += n;
        }
        CHECK_MSG(hostKeyAlgs.find("ssh-ed25519") != std::string::npos, "KEXINIT offers the ed25519 host key");
    }
    return pf_test::TestExitCode();
}
