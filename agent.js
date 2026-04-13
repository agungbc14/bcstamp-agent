const express = require('express');
const os = require('os');
const crypto = require('crypto');

const app = express();

// ===============================
// CONFIG
// ===============================
const PORT = 5000;
const SECRET = 'APPWEBBCSTAMP';

// ===============================
// CORS (WAJIB BIAR WEB BISA AKSES)
// ===============================
app.use((req, res, next) => {
    res.header("Access-Control-Allow-Origin", "*");
    res.header("Access-Control-Allow-Headers", "*");
    next();
});

// ===============================
// AMBIL DEVICE ID (MAC ADDRESS)
// ===============================
function getDeviceId(){
    const nets = os.networkInterfaces();
    let mac = '';

    for (const name of Object.keys(nets)) {
        for (const net of nets[name]) {

            // ambil MAC yang valid (bukan internal)
            if (!net.internal && net.mac && net.mac !== '00:00:00:00:00:00') {
                mac = net.mac;
                break;
            }
        }
        if(mac) break;
    }

    // fallback kalau tidak dapat MAC
    if(!mac){
        mac = os.hostname();
    }

    // hash jadi device_id
    return crypto.createHash('sha256').update(mac).digest('hex');
}

// ===============================
// GENERATE SIGNATURE
// ===============================
function generateSignature(device_id, timestamp){
    const raw = device_id + '|' + timestamp;

    return crypto
        .createHmac('sha256', SECRET)
        .update(raw)
        .digest('hex');
}

// ===============================
// ENDPOINT DEVICE
// ===============================
app.get('/device', (req, res) => {

    try{

        const device_id = getDeviceId();
        const timestamp = Math.floor(Date.now() / 1000);
        const signature = generateSignature(device_id, timestamp);

        res.json({
            device_id: device_id,
            signature: signature,
            timestamp: timestamp
        });

    }catch(err){

        res.status(500).json({
            error: true,
            message: "Gagal mengambil data device"
        });

    }

});

// ===============================
// TEST ENDPOINT (OPTIONAL)
// ===============================
app.get('/', (req, res) => {
    res.send('BC STAMP Agent aktif');
});

// ===============================
// START SERVER
// ===============================
app.listen(PORT, () => {
    console.log('===================================');
    console.log('✅ BC STAMP AGENT AKTIF');
    console.log('===================================');
    console.log('URL     : http://127.0.0.1:' + PORT);
    console.log('Endpoint: /device');
    console.log('===================================');
});