#pragma once

#include <QDialog>
#include <QList>
#include <QMap>
#include <QProcess>

#include <functional>

class QLineEdit;
class QPlainTextEdit;
class QPushButton;

// A reusable "fill in a few fields, run a pontus-cli subcommand, stream its
// output" dialog — the GUI face of the CLI discovery/diagnostic tools that shell
// out (D-008): standalone traceroute (F-039), DNS hygiene (F-041), CT discovery
// (F-043) and passive listen (F-047). Configured with a field list and an args
// builder, so one class serves them all.
class ToolDialog : public QDialog {
    Q_OBJECT
public:
    struct Field {
        QString key;         // identifier handed to the args builder
        QString label;       // form-row label
        QString placeholder; // hint text
        QString defaultText; // initial value
        bool required = false;
    };
    // Turns the field values into the full pontus-cli argument list.
    using ArgsBuilder = std::function<QStringList(const QMap<QString, QString>&)>;

    ToolDialog(const QString& title, QString cliPath, const QString& note, QList<Field> fields,
               ArgsBuilder buildArgs, const QString& runLabel, bool mutatesStore,
               QWidget* parent = nullptr);

    // The store path a successful *mutating* run wrote into (for inventory refresh);
    // empty for read-only tools, or when the run failed.
    QString mutatedDatabase() const { return mutatedDb_; }

private slots:
    void onRun();
    void onOutput();
    void onFinished(int exitCode, QProcess::ExitStatus status);

private:
    void setRunning(bool running);

    QString cliPath_;
    QList<Field> fields_;
    QMap<QString, QLineEdit*> edits_;
    ArgsBuilder buildArgs_;
    QString runLabel_;
    bool mutatesStore_ = false;
    QString mutatedDb_;

    QProcess* proc_ = nullptr;
    QPlainTextEdit* output_ = nullptr;
    QPushButton* runBtn_ = nullptr;
};
