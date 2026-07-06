// Thin C++ wrapper over the pontus-ffi C ABI: owns the store handle and returns
// parsed JSON (Qt types), so the rest of the GUI never touches raw C strings.
#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>

#include "pontus.h"

class PontusClient {
public:
    PontusClient() = default;
    ~PontusClient();

    PontusClient(const PontusClient&) = delete;
    PontusClient& operator=(const PontusClient&) = delete;

    bool open(const QString& dbPath);
    void close();
    bool isOpen() const { return handle_ != nullptr; }
    QString dbPath() const { return dbPath_; }

    QString version();
    QJsonArray assets();
    QJsonArray scans(long long limit);
    QJsonArray assetHistory(long long assetId);
    // Per-asset exposure/risk history across scans, oldest first (F-034).
    QJsonArray assetRiskTimeline(long long assetId);
    QJsonArray diff(long long fromScan, long long toScan);
    QJsonArray topology(long long scanId);
    QJsonArray risk(long long scanId);
    QJsonArray observations(long long scanId);
    QJsonArray findings(long long scanId);
    // Estate-wide TLS certificate inventory, soonest expiry first (F-042).
    QJsonArray certificates();
    // Render a scan as a report ("html"/"json"/"sarif"/"csv"); empty on failure.
    QString exportScan(long long scanId, const QString& format);
    // Fetch + verify a plugin registry's index; empty array if it can't be
    // fetched/verified. Needs no open store.
    QJsonArray registryIndex(const QString& registry, const QString& pubkey);
    // Install a plugin from a registry (verifying its signature); returns the
    // installed path, or empty on failure. Needs no open store.
    QString registryInstall(const QString& registry, const QString& name,
                            const QString& pubkey, const QString& dir);
    // The local machine's network configuration; needs no open store.
    QJsonObject localConfig();
    // Overview-dashboard summary (F-031): counts, up/down, new-since-baseline,
    // most-exposed services and recent drift. Empty object if no store is open.
    QJsonObject overview();

    bool setBaseline(long long scanId);
    long long baseline(); // -1 if none set

    // Asset annotations (F-032): tags/note/owner on a durable asset.
    QJsonObject annotation(long long assetId); // empty object if none set
    // Asset enrichment (F-027): ASN/owner/country/cloud. Empty if not enriched.
    QJsonObject enrichment(long long assetId);
    // Reconciled OS (F-040): every OS signal merged into one guess with an
    // evidence trail. Empty object if the asset has no OS signals.
    QJsonObject reconciledOs(long long assetId);
    // Availability summary (F-044): per monitored asset, latest status + uptime/RTT
    // stats over the recent `window` samples, worst-uptime first.
    QJsonArray availability(long long window = 100);
    bool setAnnotation(long long assetId, const QString& tags, const QString& note,
                       const QString& owner);

private:
    PontusHandle* handle_ = nullptr;
    QString dbPath_;
};
