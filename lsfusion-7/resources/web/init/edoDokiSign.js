// EdoDoki: открепленная подпись CAdES-BES файла в браузере пользователя для Доки (Калуга Астрал).
// Подпись ставится на компьютере пользователя: КриптоПро ЭЦП Browser plug-in или Рутокен Плагин — что установлено
// (Рутокен Плагин в приоритете: он бесплатный и не требует лицензии КриптоПро CSP). Ключ никуда не передаётся.
// Библиотеки плагинов (web/edoDoki/*.js) загружаются сервером перед первым вызовом (INTERNAL CLIENT WAIT).
//
// edoDokiSign(dataBase64, inn, preferred, controller, resolve, reject)
//   dataBase64 — подписываемый файл в base64; inn — ИНН владельца сертификата (выбор сертификата, можно пусто);
//   preferred — 'rutoken' / 'cryptopro' / пусто (авто). Результат — JSON-строка {ok, signature, plugin, certificate, error}.

(function () {
    function result(resolve, obj) {
        resolve(JSON.stringify(obj));
    }

    function cleanBase64(s) {
        return String(s).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    }

    function withTimeout(promise, ms, message) {
        return Promise.race([promise, new Promise(function (_, rej) {
            setTimeout(function () { rej(new Error(message)); }, ms);
        })]);
    }

    // ---------- Рутокен Плагин ----------
    function rutokenAvailable() {
        if (!window.rutoken) return Promise.resolve(null);
        return withTimeout(window.rutoken.ready.then(function () {
            return (window.chrome || typeof InstallTrigger !== 'undefined') ? window.rutoken.isExtensionInstalled() : true;
        }).then(function (ext) {
            return ext ? window.rutoken.isPluginInstalled() : false;
        }).then(function (installed) {
            return installed ? window.rutoken.loadPlugin() : null;
        }), 5000, 'Рутокен Плагин не ответил').catch(function () { return null; });
    }

    function rutokenSubjectValue(subject, rdn) {
        for (var i = 0; i < (subject || []).length; i++) {
            if (subject[i].rdn === rdn) return subject[i].value;
        }
        return null;
    }

    async function rutokenSign(plugin, dataBase64, inn) {
        var devices = await plugin.enumerateDevices();
        if (!devices.length) throw new Error('Рутокен не подключён');
        var candidates = [];
        for (var d = 0; d < devices.length; d++) {
            var certs = await plugin.enumerateCertificates(devices[d], plugin.CERT_CATEGORY_USER);
            for (var c = 0; c < certs.length; c++) {
                var info = await plugin.parseCertificate(devices[d], certs[c]);
                var certInn = rutokenSubjectValue(info.subject, 'INN') || rutokenSubjectValue(info.subject, 'innLe');
                var notAfter = info.validNotAfter ? new Date(info.validNotAfter) : null;
                if (notAfter && notAfter < new Date()) continue;
                if (inn && certInn && certInn.replace(/^0+/, '') !== String(inn).replace(/^0+/, '')) continue;
                candidates.push({ device: devices[d], cert: certs[c], name: rutokenSubjectValue(info.subject, 'commonName') });
            }
        }
        if (!candidates.length) throw new Error('На Рутокене нет действующего сертификата' + (inn ? ' с ИНН ' + inn : ''));
        var chosen = candidates[0];
        var pin = window.prompt('PIN-код Рутокена для подписи (' + (chosen.name || 'сертификат') + '):');
        if (!pin) throw new Error('Подпись отменена: PIN не введён');
        await plugin.login(chosen.device, pin);
        try {
            var cms = await plugin.sign(chosen.device, chosen.cert, dataBase64, plugin.DATA_FORMAT_BASE64,
                { detached: true, addUserCertificate: true, addSignTime: true, useHardwareHash: false });
            return { signature: cleanBase64(cms), plugin: 'Рутокен Плагин', certificate: chosen.name };
        } finally {
            try { await plugin.logout(chosen.device); } catch (e) { /* уже вышли */ }
        }
    }

    // ---------- КриптоПро ЭЦП Browser plug-in ----------
    function cryptoproAvailable() {
        if (!window.cadesplugin) return Promise.resolve(false);
        if (window.cadesplugin.catch) window.cadesplugin.catch(function () { /* плагина нет — обработано ниже */ });
        return withTimeout(Promise.resolve(window.cadesplugin).then(function () { return true; }),
            5000, 'КриптоПро ЭЦП Browser plug-in не ответил').catch(function () { return false; });
    }

    async function cryptoproSign(dataBase64, inn) {
        var cp = window.cadesplugin;
        var store = await cp.CreateObjectAsync('CAdESCOM.Store');
        await store.Open(cp.CAPICOM_CURRENT_USER_STORE, cp.CAPICOM_MY_STORE, cp.CAPICOM_STORE_OPEN_MAXIMUM_ALLOWED);
        try {
            var certs = await store.Certificates;
            var count = await certs.Count;
            var chosen = null, chosenName = null;
            for (var i = 1; i <= count; i++) {
                var cert = await certs.Item(i);
                var subject = await cert.SubjectName;
                var validTo = new Date(await cert.ValidToDate);
                if (validTo < new Date()) continue;
                if (!(await cert.HasPrivateKey())) continue;
                if (inn && !new RegExp('(^|[ ,])(ИНН|INN)=0*' + String(inn).replace(/^0+/, '') + '([ ,]|$)').test(subject)) continue;
                chosen = cert;
                var m = /CN=([^,]+)/.exec(subject);
                chosenName = m ? m[1] : subject;
                break;
            }
            if (!chosen) throw new Error('В КриптоПро нет действующего сертификата с закрытым ключом' + (inn ? ' и ИНН ' + inn : ''));
            var signer = await cp.CreateObjectAsync('CAdESCOM.CPSigner');
            await signer.propset_Certificate(chosen);
            await signer.propset_CheckCertificate(true);
            var signedData = await cp.CreateObjectAsync('CAdESCOM.CadesSignedData');
            await signedData.propset_ContentEncoding(cp.CADESCOM_BASE64_TO_BINARY);
            await signedData.propset_Content(dataBase64);
            var signature = await signedData.SignCades(signer, cp.CADESCOM_CADES_BES, true);
            return { signature: cleanBase64(signature), plugin: 'КриптоПро', certificate: chosenName };
        } finally {
            try { await store.Close(); } catch (e) { /* уже закрыт */ }
        }
    }

    async function sign(dataBase64, inn, preferred) {
        var rutokenPlugin = preferred === 'cryptopro' ? null : await rutokenAvailable();
        if (rutokenPlugin) return rutokenSign(rutokenPlugin, dataBase64, inn);
        if (preferred !== 'rutoken' && await cryptoproAvailable()) return cryptoproSign(dataBase64, inn);
        throw new Error('Не найден плагин подписи: установите Рутокен Плагин (и расширение «Адаптер Рутокен Плагин») ' +
            'или КриптоПро ЭЦП Browser plug-in с расширением для браузера');
    }

    window.edoDokiSign = function (dataBase64, inn, preferred, controller, resolve, reject) {
        sign(dataBase64, inn, preferred).then(function (r) {
            result(resolve, { ok: true, signature: r.signature, plugin: r.plugin, certificate: r.certificate });
        }, function (e) {
            result(resolve, { ok: false, error: (e && (e.message || e.description)) || String(e) });
        });
    };

    // какие плагины видны в этом браузере (для проверки без подписи)
    window.edoDokiSignCheck = function (controller, resolve, reject) {
        Promise.all([rutokenAvailable(), cryptoproAvailable()]).then(function (r) {
            result(resolve, { rutoken: !!r[0], cryptopro: !!r[1] });
        }, function (e) {
            result(resolve, { rutoken: false, cryptopro: false, error: String(e) });
        });
    };
})();
