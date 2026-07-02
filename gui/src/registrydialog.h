#pragma once

#include <QDialog>

class PontusClient;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;

// Plugin registry browser/installer (F-026). Enter a registry URL (or local dir)
// and its trusted public key, fetch + verify the signed index, then install a
// selected plugin into a chosen directory — the signature is verified before
// anything is written. Registry/key/dir are remembered in QSettings.
class RegistryDialog : public QDialog {
    Q_OBJECT
public:
    RegistryDialog(PontusClient* client, QWidget* parent = nullptr);

private slots:
    void onFetch();
    void onInstall();
    void onBrowseDir();

private:
    PontusClient* client_ = nullptr;
    QLineEdit* registry_ = nullptr;
    QLineEdit* pubkey_ = nullptr;
    QLineEdit* dir_ = nullptr;
    QTableWidget* table_ = nullptr;
    QPushButton* installBtn_ = nullptr;
    QLabel* status_ = nullptr;
};
