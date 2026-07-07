#pragma once

#include <QMainWindow>

#include "pontusclient.h"

class RiskTimelineWidget;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QSortFilterProxyModel;
class QSplitter;
class QStandardItemModel;
class QTableView;
class QTableWidget;
class QTextEdit;
class QCloseEvent;

// The Pontus home screen (F-008): the asset inventory as a filterable table with a
// detail pane showing the selected asset's observation history. Reads through the
// pontus-ffi shim; displays a store the CLI populated.
class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);

    // Open and display a store; safe to call with an empty path (no-op).
    void openDatabase(const QString& path);

protected:
    // Persist splitter + inventory column sizes on exit (F-035 tier 4).
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onOpen();
    void onRefresh();
    void onNewScan();
    void onDeepScan();
    void onPassiveListen();
    void onCtDiscovery();
    void onTraceroute();
    void onDnsHygiene();
    void onDiff();
    void onHeatmap();
    void onTopology();
    void onRisk();
    void onOverview();
    void onTimeline();
    void onFindings();
    void onCerts();
    void onAvailability();
    void onExport();
    void onRegistry();
    void onNetConfig();
    void onFilterChanged(const QString& text);
    void onSelectionChanged();
    void onSaveAnnotation();
    void onViewSelected(int index);
    void onSaveView();
    void onDeleteView();
    void onCommandPalette();
    void onAbout();
    void onManual();

private:
    void reload();
    void reloadViews();  // rebuild the saved-views combo from QSettings (F-030)
    void applyDensity(const QString& density); // row heights: comfortable/compact
    void selectAssetRow(long long assetId); // select+scroll to an asset (F-035)
    void showHistory(long long assetId, const QString& identity, const QString& mac);
    // Locate a pontus-cli to drive scans (D-008): $PONTUS_CLI, then alongside the
    // GUI / the dev target dir, then PATH. Empty if none found.
    QString findPontusCli() const;
    // Locate docs/MANUAL.md next to the binary or in the dev tree; empty if absent.
    QString findManual() const;

    PontusClient client_;
    QSplitter* splitter_ = nullptr;         // persisted across sessions (tier 4)
    QStandardItemModel* model_ = nullptr;
    QSortFilterProxyModel* proxy_ = nullptr;
    QTableView* table_ = nullptr;
    QLineEdit* filter_ = nullptr;
    QComboBox* views_ = nullptr;            // saved views / smart filters (F-030)
    QPushButton* deleteViewBtn_ = nullptr;
    bool applyingView_ = false;             // guard: suppress combo reset while applying a view
    QLabel* detailHeader_ = nullptr;
    QLabel* macLabel_ = nullptr;
    QLabel* enrichLabel_ = nullptr; // ASN/owner/country/cloud (F-027)
    QLabel* osLabel_ = nullptr;     // reconciled OS + evidence trail (F-040)
    QTableWidget* history_ = nullptr;
    RiskTimelineWidget* riskTimeline_ = nullptr;
    QTextEdit* inspection_ = nullptr;

    // Annotation editor (F-032) for the selected asset.
    long long currentAsset_ = -1;
    QLineEdit* tagsEdit_ = nullptr;
    QLineEdit* ownerEdit_ = nullptr;
    QLineEdit* noteEdit_ = nullptr;
    QPushButton* saveAnnBtn_ = nullptr;
};
