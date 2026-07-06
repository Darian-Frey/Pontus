#include "pontusclient.h"

#include <QJsonDocument>

namespace {
// Parse a JSON string returned by the shim into a QJsonArray, then free it per the
// ownership contract (Rust allocated it; we must call pontus_string_free).
QJsonArray parseAndFree(char* json) {
    if (!json) {
        return {};
    }
    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray(json));
    pontus_string_free(json);
    return doc.array();
}
} // namespace

PontusClient::~PontusClient() {
    close();
}

bool PontusClient::open(const QString& dbPath) {
    close();
    const QByteArray utf8 = dbPath.toUtf8();
    handle_ = pontus_open(utf8.constData());
    if (handle_) {
        dbPath_ = dbPath;
    }
    return handle_ != nullptr;
}

void PontusClient::close() {
    if (handle_) {
        pontus_close(handle_);
        handle_ = nullptr;
    }
    dbPath_.clear();
}

QString PontusClient::version() {
    char* v = pontus_version();
    const QString s = v ? QString::fromUtf8(v) : QString();
    if (v) {
        pontus_string_free(v);
    }
    return s;
}

QJsonArray PontusClient::assets() {
    return handle_ ? parseAndFree(pontus_assets_json(handle_)) : QJsonArray{};
}

QJsonArray PontusClient::scans(long long limit) {
    return handle_ ? parseAndFree(pontus_scans_json(handle_, limit)) : QJsonArray{};
}

QJsonArray PontusClient::assetHistory(long long assetId) {
    return handle_ ? parseAndFree(pontus_asset_history_json(handle_, assetId)) : QJsonArray{};
}

QJsonArray PontusClient::assetRiskTimeline(long long assetId) {
    return handle_ ? parseAndFree(pontus_asset_risk_timeline_json(handle_, assetId)) : QJsonArray{};
}

QJsonArray PontusClient::diff(long long fromScan, long long toScan) {
    return handle_ ? parseAndFree(pontus_diff_json(handle_, fromScan, toScan)) : QJsonArray{};
}

QJsonArray PontusClient::topology(long long scanId) {
    return handle_ ? parseAndFree(pontus_topology_json(handle_, scanId)) : QJsonArray{};
}

QJsonArray PontusClient::risk(long long scanId) {
    return handle_ ? parseAndFree(pontus_risk_json(handle_, scanId)) : QJsonArray{};
}

QJsonArray PontusClient::observations(long long scanId) {
    return handle_ ? parseAndFree(pontus_observations_json(handle_, scanId)) : QJsonArray{};
}

QJsonArray PontusClient::findings(long long scanId) {
    return handle_ ? parseAndFree(pontus_findings_json(handle_, scanId)) : QJsonArray{};
}

QJsonArray PontusClient::certificates() {
    return handle_ ? parseAndFree(pontus_certificates_json(handle_)) : QJsonArray{};
}

QString PontusClient::exportScan(long long scanId, const QString& format) {
    if (!handle_) {
        return {};
    }
    const QByteArray fmt = format.toUtf8();
    char* out = pontus_export(handle_, scanId, fmt.constData());
    if (!out) {
        return {};
    }
    const QString text = QString::fromUtf8(out);
    pontus_string_free(out); // Rust allocated it; we own freeing it.
    return text;
}

QJsonArray PontusClient::registryIndex(const QString& registry, const QString& pubkey) {
    // Registry endpoints need no open store; they fetch + verify over the network.
    const QByteArray r = registry.toUtf8();
    const QByteArray p = pubkey.toUtf8();
    return parseAndFree(pontus_registry_index_json(r.constData(), p.constData(), 8000));
}

QString PontusClient::registryInstall(const QString& registry, const QString& name,
                                      const QString& pubkey, const QString& dir) {
    const QByteArray r = registry.toUtf8();
    const QByteArray n = name.toUtf8();
    const QByteArray p = pubkey.toUtf8();
    const QByteArray d = dir.toUtf8();
    char* out = pontus_registry_install(r.constData(), n.constData(), p.constData(), d.constData(), 30000);
    if (!out) {
        return {};
    }
    const QString path = QString::fromUtf8(out);
    pontus_string_free(out);
    return path;
}

QJsonObject PontusClient::localConfig() {
    char* json = pontus_local_config_json(); // no handle — it queries this machine
    if (!json) {
        return {};
    }
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray(json)).object();
    pontus_string_free(json);
    return obj;
}

QJsonObject PontusClient::overview() {
    if (!handle_) {
        return {};
    }
    char* json = pontus_overview_json(handle_);
    if (!json) {
        return {};
    }
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray(json)).object();
    pontus_string_free(json);
    return obj;
}

bool PontusClient::setBaseline(long long scanId) {
    return handle_ ? pontus_set_baseline(handle_, scanId) : false;
}

long long PontusClient::baseline() {
    return handle_ ? pontus_baseline(handle_) : -1;
}

QJsonObject PontusClient::annotation(long long assetId) {
    if (!handle_) {
        return {};
    }
    char* json = pontus_annotation_json(handle_, assetId);
    if (!json) {
        return {};
    }
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray(json)).object(); // "null" → {}
    pontus_string_free(json);
    return obj;
}

QJsonObject PontusClient::enrichment(long long assetId) {
    if (!handle_) {
        return {};
    }
    char* json = pontus_enrichment_json(handle_, assetId);
    if (!json) {
        return {};
    }
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray(json)).object(); // "null" → {}
    pontus_string_free(json);
    return obj;
}

QJsonObject PontusClient::reconciledOs(long long assetId) {
    if (!handle_) {
        return {};
    }
    char* json = pontus_reconciled_os_json(handle_, assetId);
    if (!json) {
        return {};
    }
    const QJsonObject obj = QJsonDocument::fromJson(QByteArray(json)).object(); // "null" → {}
    pontus_string_free(json);
    return obj;
}

QJsonArray PontusClient::availability(long long window) {
    return handle_ ? parseAndFree(pontus_availability_json(handle_, window)) : QJsonArray{};
}

bool PontusClient::setAnnotation(long long assetId, const QString& tags, const QString& note,
                                 const QString& owner) {
    if (!handle_) {
        return false;
    }
    const QByteArray t = tags.toUtf8();
    const QByteArray n = note.toUtf8();
    const QByteArray o = owner.toUtf8();
    return pontus_set_annotation(handle_, assetId, t.constData(), n.constData(), o.constData());
}
