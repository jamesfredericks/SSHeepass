#ifndef SSHTERMINALWIDGET_H
#define SSHTERMINALWIDGET_H

#include <QWidget>
#include <QThread>
#include <QByteArray>
#include <QString>
#include <qtermwidget.h>
#include <libssh/libssh.h>

class QVBoxLayout;

class SshWorker : public QThread
{
    Q_OBJECT
public:
    explicit SshWorker(const QString& host, int port, const QString& user, const QString& password, const QByteArray& privateKey, QObject* parent = nullptr);
    ~SshWorker() override;

    void run() override;
    void stop();

signals:
    void dataReceived(const QByteArray& data);
    void connectedToHost();
    void error(const QString& msg);

public slots:
    void sendData(const QByteArray& data);

private:
    QString m_host;
    int m_port;
    QString m_user;
    QString m_password;
    QByteArray m_privateKey;
    ssh_session m_session;
    ssh_channel m_channel;
    bool m_running;
};

class SshTerminalWidget : public QWidget
{
    Q_OBJECT

public:
    explicit SshTerminalWidget(QWidget* parent = nullptr);
    ~SshTerminalWidget() override;

    void connectToHost(const QString& host, int port, const QString& user, const QString& password, const QByteArray& privateKey = QByteArray());

private slots:
    void onDataReceived(const QByteArray& data);
    void onBackendData(const char* data, int len);
    void onConnected();
    void onError(const QString& msg);

private:
    QTermWidget* m_terminal;
    QVBoxLayout* m_layout;
    ssh_session m_sshSession;
    SshWorker* m_worker = nullptr;
};

#endif // SSHTERMINALWIDGET_H
