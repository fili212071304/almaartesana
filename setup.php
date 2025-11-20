<?php
ini_set('display_errors', 1);
error_reporting(E_ALL);
echo "<pre>";

$servidor = "localhost";
$usuario = "root";
$password = "";
$basedatos = "alma_artesana";

$conexion = new mysqli($servidor, $usuario, $password);

if ($conexion->connect_error) {
    die("Error de conexión: " . $conexion->connect_error);
} else {
    echo "Conexión a MySQL exitosa.\n";
}

// Crear base de datos si no existe
$sql_create_db = "CREATE DATABASE IF NOT EXISTS alma_artesana CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci";
if ($conexion->query($sql_create_db) === TRUE) {
    echo "Base de datos creada o ya existe.\n";
} else {
    echo "Error creando base de datos: " . $conexion->error . "\n";
}

// Seleccionar la base de datos
$conexion->select_db($basedatos);

// Crear tabla usuarios mejorada
$sql_usuarios = "CREATE TABLE IF NOT EXISTS usuarios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(100) NOT NULL,
    correo VARCHAR(100) UNIQUE NOT NULL,
    clave VARCHAR(255) NOT NULL,
    rol ENUM('usuario', 'admin') DEFAULT 'usuario',
    activo BOOLEAN DEFAULT TRUE,
    intentos_login INT DEFAULT 0,
    bloqueado_hasta DATETIME NULL,
    fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ultimo_login TIMESTAMP NULL,
    token_recuperacion VARCHAR(255) NULL,
    token_expiracion DATETIME NULL
)";

if ($conexion->query($sql_usuarios) === TRUE) {
    echo "Tabla usuarios creada o ya existe.\n";
} else {
    echo "Error creando tabla usuarios: " . $conexion->error . "\n";
}

// Crear tabla logs_seguridad
$sql_logs = "CREATE TABLE IF NOT EXISTS logs_seguridad (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NULL,
    tipo_evento VARCHAR(50) NOT NULL,
    descripcion TEXT,
    ip_address VARCHAR(45),
    user_agent TEXT,
    fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE SET NULL
)";

if ($conexion->query($sql_logs) === TRUE) {
    echo "Tabla logs_seguridad creada o ya existe.\n";
} else {
    echo "Error creando tabla logs_seguridad: " . $conexion->error . "\n";
}

// Crear tabla productos mejorada
$sql_productos = "CREATE TABLE IF NOT EXISTS productos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(100) NOT NULL,
    descripcion TEXT,
    precio INT NOT NULL,
    stock INT DEFAULT 10,
    imagen VARCHAR(100),
    activo BOOLEAN DEFAULT TRUE,
    fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    fecha_actualizacion TIMESTAMP NULL,
    categoria VARCHAR(50)
)";

if ($conexion->query($sql_productos) === TRUE) {
    echo "Tabla productos creada o ya existe.\n";
} else {
    echo "Error creando tabla productos: " . $conexion->error . "\n";
}

// Crear tabla pedidos
$sql_pedidos = "CREATE TABLE IF NOT EXISTS pedidos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    total INT NOT NULL,
    estado ENUM('pendiente', 'procesado', 'enviado', 'completado', 'cancelado') DEFAULT 'pendiente',
    metodo_pago ENUM('tarjeta_credito', 'tarjeta_debito', 'paypal') NOT NULL,
    direccion_envio TEXT NOT NULL,
    ciudad_envio VARCHAR(100) NOT NULL,
    departamento_envio VARCHAR(100) NOT NULL,
    telefono_contacto VARCHAR(20),
    fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
)";

if ($conexion->query($sql_pedidos) === TRUE) {
    echo "Tabla pedidos creada o ya existe.\n";
} else {
    echo "Error creando tabla pedidos: " . $conexion->error . "\n";
}

// Crear tabla pedido_items
$sql_pedido_items = "CREATE TABLE IF NOT EXISTS pedido_items (
    id INT AUTO_INCREMENT PRIMARY KEY,
    pedido_id INT NOT NULL,
    producto_id INT NOT NULL,
    cantidad INT NOT NULL,
    precio INT NOT NULL,
    FOREIGN KEY (pedido_id) REFERENCES pedidos(id),
    FOREIGN KEY (producto_id) REFERENCES productos(id)
)";

if ($conexion->query($sql_pedido_items) === TRUE) {
    echo "Tabla pedido_items creada o ya existe.\n";
} else {
    echo "Error creando tabla pedido_items: " . $conexion->error . "\n";
}

// Crear tabla inventario_movimientos
$sql_inventario_movimientos = "CREATE TABLE IF NOT EXISTS inventario_movimientos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    producto_id INT NOT NULL,
    tipo_movimiento ENUM('entrada', 'salida') NOT NULL,
    cantidad INT NOT NULL,
    motivo VARCHAR(255),
    fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (producto_id) REFERENCES productos(id)
)";

if ($conexion->query($sql_inventario_movimientos) === TRUE) {
    echo "Tabla inventario_movimientos creada o ya existe.\n";
} else {
    echo "Error creando tabla inventario_movimientos: " . $conexion->error . "\n";
}

// Crear tabla pagos
$sql_pagos = "CREATE TABLE IF NOT EXISTS pagos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    pedido_id INT NOT NULL,
    metodo_pago VARCHAR(50) NOT NULL,
    monto INT NOT NULL,
    estado ENUM('pendiente', 'completado', 'fallido') DEFAULT 'pendiente',
    fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (pedido_id) REFERENCES pedidos(id)
)";

if ($conexion->query($sql_pagos) === TRUE) {
    echo "Tabla pagos creada o ya existe.\n";
} else {
    echo "Error creando tabla pagos: " . $conexion->error . "\n";
}

// Crear tabla comentarios
$sql_comentarios = "CREATE TABLE IF NOT EXISTS comentarios (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    producto_id INT NULL,
    comentario TEXT NOT NULL,
    calificacion INT CHECK (calificacion >= 1 AND calificacion <= 5),
    aprobado BOOLEAN DEFAULT FALSE,
    fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
    FOREIGN KEY (producto_id) REFERENCES productos(id) ON DELETE SET NULL
)";

if ($conexion->query($sql_comentarios) === TRUE) {
    echo "Tabla comentarios creada o ya existe.\n";
} else {
    echo "Error creando tabla comentarios: " . $conexion->error . "\n";
}

// Crear tabla origen_consumidor
$sql_origen = "CREATE TABLE IF NOT EXISTS origen_consumidor (
    id INT AUTO_INCREMENT PRIMARY KEY,
    usuario_id INT NOT NULL,
    pais VARCHAR(100) NOT NULL,
    departamento VARCHAR(100),
    ciudad VARCHAR(100) NOT NULL,
    direccion TEXT NOT NULL,
    codigo_postal VARCHAR(20),
    telefono VARCHAR(20),
    fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    fecha_actualizacion TIMESTAMP NULL,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE,
    UNIQUE KEY unique_usuario_origen (usuario_id)
)";

if ($conexion->query($sql_origen) === TRUE) {
    echo "Tabla origen_consumidor creada o ya existe.\n";
} else {
    echo "Error creando tabla origen_consumidor: " . $conexion->error . "\n";
}

// Insertar usuario administrador
$admin_password = password_hash('admin123', PASSWORD_DEFAULT);
$sql_admin = "INSERT IGNORE INTO usuarios (id, nombre, correo, clave, rol) VALUES (1, 'Administrador', 'admin@almaartesana.com', '$admin_password', 'admin')";
if ($conexion->query($sql_admin) === TRUE) {
    echo "Usuario administrador insertado o ya existe.\n";
} else {
    echo "Error insertando usuario administrador: " . $conexion->error . "\n";
}

// Insertar productos de ejemplo
$productos_ejemplo = [
    [1, 'Camisa Bordada', 'Camisa de algodón con bordados tradicionales de pueblos indígenas.', 45000, 30, 'fas fa-tshirt', 'textil'],
    [2, 'Pantalón Artesanal', 'Pantalón tejido a mano con lana natural de ovejas locales.', 52000, 25, 'fas fa-tshirt', 'textil'],
    [3, 'Collar de Cerámica', 'Collar con cuentas de cerámica pintadas a mano, cada una con diseños únicos.', 38000, 20, 'fas fa-gem', 'joyeria'],
    [4, 'Maceta Tejida', 'Maceta tejida a mano con fibras naturales, perfecta para plantas pequeñas.', 32000, 15, 'fas fa-home', 'decoracion'],
    [5, 'Bolso Artesanal', 'Bolso tejido con fibras naturales y diseños tradicionales de la región.', 55000, 10, 'fas fa-shopping-bag', 'textil'],
    [6, 'Juego de Platos', 'Set de 4 platos de cerámica con diseño único, ideales para comidas especiales.', 89000, 8, 'fas fa-utensils', 'ceramica'],
    [7, 'Manta Tejida', 'Manta tejida a mano con lana natural, perfecta para climas frescos.', 65000, 12, 'fas fa-blanket', 'textil'],
    [8, 'Jarrón Pintado', 'Jarrón de cerámica pintado a mano con motivos florales tradicionales.', 42000, 6, 'fas fa-palette', 'decoracion'],
    [9, 'Pulsera de Hilos', 'Pulsera tejida con hilos de colores, cada una con diseño único.', 18000, 25, 'fas fa-circle', 'joyeria'],
    [10, 'Cesta de Mimbre', 'Cesta tejida con mimbre natural, ideal para almacenamiento o decoración.', 35000, 18, 'fas fa-shopping-basket', 'artesania']
];

foreach ($productos_ejemplo as $prod) {
    $check = $conexion->query("SELECT id FROM productos WHERE id=$prod[0]");
    if ($check->num_rows == 0) {
        $sql_insert = "INSERT INTO productos (id, nombre, descripcion, precio, stock, imagen, categoria) VALUES ($prod[0], '$prod[1]', '$prod[2]', $prod[3], $prod[4], '$prod[5]', '$prod[6]')";
        if ($conexion->query($sql_insert) === TRUE) {
            echo "Producto $prod[1] insertado.\n";
        } else {
            echo "Error insertando producto: " . $conexion->error . "\n";
        }
    }
}

// Insertar movimientos iniciales de inventario
foreach ($productos_ejemplo as $prod) {
    $check_mov = $conexion->query("SELECT id FROM inventario_movimientos WHERE producto_id=$prod[0] AND tipo_movimiento='entrada'");
    if ($check_mov->num_rows == 0) {
        $sql_mov = "INSERT INTO inventario_movimientos (producto_id, tipo_movimiento, cantidad, motivo) VALUES ($prod[0], 'entrada', $prod[4], 'Inventario inicial')";
        if ($conexion->query($sql_mov) === TRUE) {
            echo "Movimiento de inventario para producto $prod[0] insertado.\n";
        } else {
            echo "Error insertando movimiento: " . $conexion->error . "\n";
        }
    }
}

$conexion->close();
echo "\n=== BASE DE DATOS CONFIGURADA CORRECTAMENTE ===\n";
echo "Usuario administrador: admin@almaartesana.com / admin123\n";
echo "Sistema listo para usar con inventario real y registro de pagos.\n";
echo "</pre>";
?>
