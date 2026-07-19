#pragma once

#include <memory>

#include <libtorrent/session.hpp>

class LibtorrentSession {
public:
    LibtorrentSession();
    ~LibtorrentSession();

    lt::session& get();

    void start();
    void stop();

    int setup_nat(int port);

private:
    std::unique_ptr<lt::session> session_;
};
