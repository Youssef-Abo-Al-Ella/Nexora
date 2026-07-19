#include <DHT/LibtorrentSession.h>

#include <log.h>
#include <string>

#include <libtorrent/natpmp.hpp>
#include <libtorrent/settings_pack.hpp>
#include <libtorrent/upnp.hpp>

LibtorrentSession::LibtorrentSession() {
    start();
}

LibtorrentSession::~LibtorrentSession() {
    stop();
}

lt::session& LibtorrentSession::get() {
    return *session_;
}

void LibtorrentSession::start() {
    if (session_) {
        return;
    }

    lt::settings_pack settings;
    settings.set_bool(lt::settings_pack::enable_dht, true);
    settings.set_bool(lt::settings_pack::enable_upnp, true);
    settings.set_bool(lt::settings_pack::enable_natpmp, true);
    settings.set_int(
        lt::settings_pack::alert_mask,
        lt::alert_category::dht |
        lt::alert_category::port_mapping |
        lt::alert_category::dht_log);
    settings.set_str(
        lt::settings_pack::dht_bootstrap_nodes,
        "router.utorrent.com:6881,"
        "dht.libtorrent.org:25401,"
        "router.bittorrent.com:6881,"
        "dht.transmissionbt.com:6881");

    session_ = std::make_unique<lt::session>(settings);
}

void LibtorrentSession::stop() {
    if (!session_) {
        return;
    }

    session_->abort();
    session_.reset();
}

int LibtorrentSession::setup_nat(int port) {
    if (!session_) {
        return -1;
    }

    const auto mappings = session_->add_port_mapping(
        lt::portmap_protocol::udp,
        port,
        port);

    if (mappings.empty()) {
        LogFile::getInstance().write("NAT mapping request failed to start for UDP port " + std::to_string(port), "LibtorrentSession::setup_nat", LERROR);
        return -1;
    }

    LogFile::getInstance().write("NAT mapping requested for UDP port " + std::to_string(port), "LibtorrentSession::setup_nat", INFO);
    return port;
}
