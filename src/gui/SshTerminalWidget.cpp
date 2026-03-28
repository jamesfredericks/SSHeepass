#include "SshTerminalWidget.h"
#include <QVBoxLayout>
#include <QMessageBox>
#include <QTemporaryFile>
#include <unistd.h>

SshWorker::SshWorker(const QString& host, int port, const QString& user, const QString& password, const QByteArray& privateKey, QObject* parent)
    : QThread(parent), m_host(host), m_port(port), m_user(user), m_password(password), m_privateKey(privateKey), m_session(nullptr), m_channel(nullptr), m_running(false)
{
}

SshWorker::~SshWorker()
{
    stop();
    wait();
    if (m_channel) {
        ssh_channel_close(m_channel);
        ssh_channel_free(m_channel);
    }
    if (m_session) {
        ssh_disconnect(m_session);
        ssh_free(m_session);
    }
}

void SshWorker::stop()
{
    m_running = false;
}

void SshWorker::run()
{
    m_running = true;
    bool connected = false;
    int rc = SSH_ERROR;

    for (int attempts = 0; attempts < 3; ++attempts) {
        m_session = ssh_new();
        ssh_options_set(m_session, SSH_OPTIONS_HOST, m_host.toUtf8().constData());
        ssh_options_set(m_session, SSH_OPTIONS_PORT, &m_port);
        ssh_options_set(m_session, SSH_OPTIONS_USER, m_user.toUtf8().constData());
        int timeout = 5;
        ssh_options_set(m_session, SSH_OPTIONS_TIMEOUT, &timeout);

        rc = ssh_connect(m_session);
        if (rc == SSH_OK) {
            connected = true;
            break;
        }
        
        QThread::msleep(1000);
        ssh_free(m_session);
        m_session = nullptr;
    }
    
    if (!connected) {
        emit error(QString("Failed to connect after 3 attempts. No route to host."));
        return;
    }

    bool authenticated = false;

    if (!m_privateKey.isEmpty()) {
        ssh_key privkey = nullptr;
        QTemporaryFile tempFile;
        if (tempFile.open()) {
            tempFile.write(m_privateKey);
            tempFile.flush();
            QString passStr = m_password; 
            rc = ssh_pki_import_privkey_file(tempFile.fileName().toUtf8().constData(), 
                                             passStr.isEmpty() ? nullptr : passStr.toUtf8().constData(),
                                             nullptr, nullptr, &privkey);
            if (rc == SSH_OK && privkey) {
                rc = ssh_userauth_publickey(m_session, nullptr, privkey);
                if (rc == SSH_AUTH_SUCCESS) {
                    authenticated = true;
                }
                ssh_key_free(privkey);
            }
        }
    }

    if (!authenticated) {
        rc = ssh_userauth_password(m_session, nullptr, m_password.toUtf8().constData());
        if (rc == SSH_AUTH_SUCCESS) {
            authenticated = true;
        }
    }

    if (!authenticated) {
        emit error(QString("Error authenticating: %1").arg(ssh_get_error(m_session)));
        return;
    }

    m_channel = ssh_channel_new(m_session);
    if (m_channel == nullptr) {
        emit error("Error allocating channel");
        return;
    }

    rc = ssh_channel_open_session(m_channel);
    if (rc != SSH_OK) {
        emit error(QString("Error opening channel: %1").arg(ssh_get_error(m_session)));
        return;
    }

    rc = ssh_channel_request_pty(m_channel);
    if (rc != SSH_OK) {
        emit error(QString("Error requesting pty: %1").arg(ssh_get_error(m_session)));
        return;
    }

    rc = ssh_channel_request_shell(m_channel);
    if (rc != SSH_OK) {
        emit error(QString("Error requesting shell: %1").arg(ssh_get_error(m_session)));
        return;
    }

    emit connectedToHost();

    char buffer[1024];
    while (m_running && ssh_channel_is_open(m_channel) && !ssh_channel_is_eof(m_channel)) {
        int nbytes = ssh_channel_read_nonblocking(m_channel, buffer, sizeof(buffer), 0);
        if (nbytes > 0) {
            emit dataReceived(QByteArray(buffer, nbytes));
        } else if (nbytes == 0 || nbytes == SSH_AGAIN) {
            QThread::msleep(10);
        } else {
            break;
        }
    }
}

void SshWorker::sendData(const QByteArray& data)
{
    if (m_channel && ssh_channel_is_open(m_channel)) {
        ssh_channel_write(m_channel, data.constData(), data.size());
    }
}

SshTerminalWidget::SshTerminalWidget(QWidget* parent)
    : QWidget(parent)
{
    static bool ssh_initialized = false;
    if (!ssh_initialized) {
        ssh_init();
        ssh_initialized = true;
    }

    m_layout = new QVBoxLayout(this);
    
    m_terminal = new QTermWidget(0);
    m_terminal->setColorScheme("Linux");
    m_terminal->setScrollBarPosition(QTermWidget::ScrollBarRight);
    
    m_layout->addWidget(m_terminal);
    m_layout->setContentsMargins(0, 0, 0, 0);

    m_sshSession = ssh_new();
}

SshTerminalWidget::~SshTerminalWidget()
{
    if (m_worker) {
        m_worker->stop();
        m_worker->wait();
        delete m_worker;
    }
    if (m_sshSession) {
        ssh_disconnect(m_sshSession);
        ssh_free(m_sshSession);
    }
}

void SshTerminalWidget::connectToHost(const QString& host, int port, const QString& user, const QString& password, const QByteArray& privateKey)
{
    ssh_options_set(m_sshSession, SSH_OPTIONS_HOST, host.toUtf8().constData());
    ssh_options_set(m_sshSession, SSH_OPTIONS_PORT, &port);
    ssh_options_set(m_sshSession, SSH_OPTIONS_USER, user.toUtf8().constData());
    
    if (m_worker) {
        m_worker->stop();
        m_worker->wait();
        delete m_worker;
        m_worker = nullptr;
    }

    m_worker = new SshWorker(m_sshSession, password, privateKey, this);
    
    connect(m_worker, &SshWorker::dataReceived, this, &SshTerminalWidget::onDataReceived);
    connect(m_worker, &SshWorker::connectedToHost, this, &SshTerminalWidget::onConnected);
    connect(m_worker, &SshWorker::error, this, &SshTerminalWidget::onError);
    connect(m_terminal, SIGNAL(sendData(const char*,int)), this, SLOT(onBackendData(const char*,int)));
    
    m_worker->start();
}

void SshTerminalWidget::onDataReceived(const QByteArray& data)
{
    int fd = m_terminal->getPtySlaveFd();
    if (fd >= 0) {
        ::write(fd, data.constData(), data.length());
    }
}

void SshTerminalWidget::onBackendData(const char* data, int len)
{
    if (m_worker) {
        // Send data directly using thread-safe queued connection, or simple slot call
        QMetaObject::invokeMethod(m_worker, "sendData", Qt::QueuedConnection, Q_ARG(QByteArray, QByteArray(data, len)));
    }
}

void SshTerminalWidget::onConnected()
{
    m_terminal->startTerminalTeletype();
}

void SshTerminalWidget::onError(const QString& msg)
{
    QMessageBox::critical(this, tr("SSH Error"), msg);
}
