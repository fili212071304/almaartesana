<?php
session_start();

// Configuración de seguridad
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_secure', 1);
ini_set('session.use_strict_mode', 1);

// Conexión a la base de datos con XAMPP
$servidor = "localhost";
$usuario = "root";
$password = ""; // Por defecto en XAMPP está vacío
$basedatos = "alma_artesana";

$conexion = new mysqli($servidor, $usuario, $password, $basedatos);

// Verificar conexión
if ($conexion->connect_error) {
    die("Error de conexión: " . $conexion->connect_error);
}

// --- CREAR TABLAS MEJORADAS SI NO EXISTEN ---
$tablas = [
    "CREATE TABLE IF NOT EXISTS usuarios (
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
    )",

    "CREATE TABLE IF NOT EXISTS logs_seguridad (
        id INT AUTO_INCREMENT PRIMARY KEY,
        usuario_id INT NULL,
        tipo_evento VARCHAR(50) NOT NULL,
        descripcion TEXT,
        ip_address VARCHAR(45),
        user_agent TEXT,
        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )",

    "CREATE TABLE IF NOT EXISTS productos (
        id INT AUTO_INCREMENT PRIMARY KEY,
        nombre VARCHAR(100) NOT NULL,
        descripcion TEXT,
        precio INT NOT NULL,
        stock INT DEFAULT 10,
        imagen VARCHAR(100),
        activo BOOLEAN DEFAULT TRUE,
        fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        fecha_actualizacion TIMESTAMP NULL
    )",

    "CREATE TABLE IF NOT EXISTS pedidos (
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
    )",

    "CREATE TABLE IF NOT EXISTS pedido_items (
        id INT AUTO_INCREMENT PRIMARY KEY,
        pedido_id INT NOT NULL,
        producto_id INT NOT NULL,
        cantidad INT NOT NULL,
        precio INT NOT NULL,
        FOREIGN KEY (pedido_id) REFERENCES pedidos(id),
        FOREIGN KEY (producto_id) REFERENCES productos(id)
    )",

    "CREATE TABLE IF NOT EXISTS comentarios (
        id INT AUTO_INCREMENT PRIMARY KEY,
        usuario_id INT NOT NULL,
        producto_id INT NULL,
        comentario TEXT NOT NULL,
        calificacion INT CHECK (calificacion >= 1 AND calificacion <= 5),
        aprobado BOOLEAN DEFAULT FALSE,
        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (usuario_id) REFERENCES usuarios(id),
        FOREIGN KEY (producto_id) REFERENCES productos(id) ON DELETE SET NULL
    )",

    "CREATE TABLE IF NOT EXISTS origen_consumidor (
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
    )"
];

foreach ($tablas as $tabla) {
    if (!$conexion->query($tabla)) {
        error_log("Error creando tabla: " . $conexion->error);
    }
}

// --- CREAR USUARIO ADMIN POR DEFECTO ---
$admin_email = "admin@almaartesana.com";
$admin_password = "admin123";
$admin_hash = password_hash($admin_password, PASSWORD_DEFAULT, ['cost' => 12]);

$stmt = $conexion->prepare("SELECT id FROM usuarios WHERE correo = ? AND rol = 'admin'");
$stmt->bind_param("s", $admin_email);
$stmt->execute();
$resultado = $stmt->get_result();

if ($resultado->num_rows == 0) {
    $stmt = $conexion->prepare("INSERT INTO usuarios (nombre, correo, clave, rol) VALUES (?, ?, ?, 'admin')");
    $admin_nombre = "Administrador";
    $stmt->bind_param("sss", $admin_nombre, $admin_email, $admin_hash);
    if ($stmt->execute()) {
        error_log("Usuario admin creado: " . $admin_email . " / " . $admin_password);
    }
}

// --- FUNCIONES DE SEGURIDAD ---
function registrarLog($conexion, $tipo_evento, $descripcion, $usuario_id = null) {
    $ip = $_SERVER['REMOTE_ADDR'];
    $user_agent = $_SERVER['HTTP_USER_AGENT'];
    
    $stmt = $conexion->prepare("INSERT INTO logs_seguridad (usuario_id, tipo_evento, descripcion, ip_address, user_agent) VALUES (?, ?, ?, ?, ?)");
    $stmt->bind_param("issss", $usuario_id, $tipo_evento, $descripcion, $ip, $user_agent);
    $stmt->execute();
}

function generarTokenSeguro($longitud = 32) {
    return bin2hex(random_bytes($longitud));
}

function limpiarEntrada($conexion, $dato) {
    return htmlspecialchars($conexion->real_escape_string(trim($dato)));
}

function verificarBloqueo($conexion, $correo) {
    $stmt = $conexion->prepare("SELECT bloqueado_hasta FROM usuarios WHERE correo = ?");
    $stmt->bind_param("s", $correo);
    $stmt->execute();
    $resultado = $stmt->get_result();
    
    if ($resultado->num_rows > 0) {
        $usuario = $resultado->fetch_assoc();
        if ($usuario['bloqueado_hasta'] && strtotime($usuario['bloqueado_hasta']) > time()) {
            return $usuario['bloqueado_hasta'];
        }
    }
    return false;
}

function incrementarIntentos($conexion, $correo) {
    $stmt = $conexion->prepare("UPDATE usuarios SET intentos_login = intentos_login + 1 WHERE correo = ?");
    $stmt->bind_param("s", $correo);
    $stmt->execute();
    
    // Verificar si superó el límite de intentos
    $stmt = $conexion->prepare("SELECT intentos_login FROM usuarios WHERE correo = ?");
    $stmt->bind_param("s", $correo);
    $stmt->execute();
    $resultado = $stmt->get_result();
    
    if ($resultado->num_rows > 0) {
        $usuario = $resultado->fetch_assoc();
        if ($usuario['intentos_login'] >= 5) {
            // Bloquear por 30 minutos
            $bloqueo_hasta = date('Y-m-d H:i:s', strtotime('+30 minutes'));
            $stmt = $conexion->prepare("UPDATE usuarios SET bloqueado_hasta = ? WHERE correo = ?");
            $stmt->bind_param("ss", $bloqueo_hasta, $correo);
            $stmt->execute();
            
            registrarLog($conexion, "BLOQUEO_CUENTA", "Cuenta bloqueada por múltiples intentos fallidos", null);
            return $bloqueo_hasta;
        }
    }
    return false;
}

function resetearIntentos($conexion, $correo) {
    $stmt = $conexion->prepare("UPDATE usuarios SET intentos_login = 0, bloqueado_hasta = NULL WHERE correo = ?");
    $stmt->bind_param("s", $correo);
    $stmt->execute();
}

// --- VERIFICACIÓN DE ADMIN ---
function esAdministrador($conexion) {
    if (!isset($_SESSION['usuario_id'])) {
        return false;
    }
    
    $stmt = $conexion->prepare("SELECT rol FROM usuarios WHERE id = ? AND activo = TRUE");
    $stmt->bind_param("i", $_SESSION['usuario_id']);
    $stmt->execute();
    $resultado = $stmt->get_result();
    
    if ($resultado->num_rows > 0) {
        $usuario = $resultado->fetch_assoc();
        return $usuario['rol'] === 'admin';
    }
    
    return false;
}

// --- VERIFICACIÓN DE SEGURIDAD EN CADA CARGA ---
function verificarSeguridadSesion() {
    if (isset($_SESSION['usuario_id'])) {
        // Verificar IP
        if ($_SESSION['ip_address'] !== $_SERVER['REMOTE_ADDR']) {
            session_destroy();
            header("Location: index.php?error=seguridad");
            exit();
        }
        
        // Verificar User Agent
        if ($_SESSION['user_agent'] !== $_SERVER['HTTP_USER_AGENT']) {
            session_destroy();
            header("Location: index.php?error=seguridad");
            exit();
        }
        
        // Verificar tiempo de sesión (8 horas máximo)
        if (time() - $_SESSION['login_time'] > 8 * 60 * 60) {
            session_destroy();
            header("Location: index.php?error=sesion_expirada");
            exit();
        }
        
        // Actualizar tiempo de sesión
        $_SESSION['login_time'] = time();
    }
}

// Ejecutar verificación de seguridad
verificarSeguridadSesion();

// Departamentos y ciudades de Colombia
$colombia = [
    'Amazonas' => ['Leticia', 'Puerto Nariño'],
    'Antioquia' => ['Medellín', 'Bello', 'Itagüí', 'Envigado', 'Apartadó', 'Turbo'],
    'Arauca' => ['Arauca', 'Saravena'],
    'Atlántico' => ['Barranquilla', 'Soledad', 'Malambo', 'Sabanalarga'],
    'Bolívar' => ['Cartagena', 'Magangué', 'El Carmen de Bolívar'],
    'Boyacá' => ['Tunja', 'Sogamoso', 'Duitama', 'Chiquinquirá'],
    'Caldas' => ['Manizales', 'La Dorada', 'Chinchiná'],
    'Caquetá' => ['Florencia', 'Belén de Los Andaquíes'],
    'Casanare' => ['Yopal', 'Aguazul'],
    'Cauca' => ['Popayán', 'Santander de Quilichao'],
    'Cesar' => ['Valledupar', 'Aguachica'],
    'Chocó' => ['Quibdó', 'Istmina'],
    'Córdoba' => ['Montería', 'Cereté', 'Sahagún'],
    'Cundinamarca' => ['Bogotá', 'Soacha', 'Girardot', 'Facatativá', 'Zipaquirá'],
    'Guainía' => ['Inírida'],
    'Guaviare' => ['San José del Guaviare'],
    'Huila' => ['Neiva', 'Pitalito', 'Garzón'],
    'La Guajira' => ['Riohacha', 'Maicao', 'Uribia'],
    'Magdalena' => ['Santa Marta', 'Ciénaga', 'Fundación'],
    'Meta' => ['Villavicencio', 'Acacías', 'Granada'],
    'Nariño' => ['Pasto', 'Tumaco', 'Ipiales'],
    'Norte de Santander' => ['Cúcuta', 'Ocaña', 'Pamplona'],
    'Putumayo' => ['Mocoa', 'Puerto Asís'],
    'Quindío' => ['Armenia', 'Calarcá', 'La Tebaida'],
    'Risaralda' => ['Pereira', 'Dosquebradas', 'Santa Rosa de Cabal'],
    'San Andrés' => ['San Andrés'],
    'Santander' => ['Bucaramanga', 'Floridablanca', 'Girón', 'Barrancabermeja'],
    'Sucre' => ['Sincelejo', 'Corozal', 'Sampués'],
    'Tolima' => ['Ibagué', 'Espinal', 'Melgar'],
    'Valle del Cauca' => ['Cali', 'Palmira', 'Buenaventura', 'Tuluá', 'Cartago'],
    'Vaupés' => ['Mitú'],
    'Vichada' => ['Puerto Carreño']
];

// Obtener información de origen del consumidor si está logueado
if (isset($_SESSION['usuario_id'])) {
    $stmt = $conexion->prepare("SELECT * FROM origen_consumidor WHERE usuario_id = ?");
    $stmt->bind_param("i", $_SESSION['usuario_id']);
    $stmt->execute();
    $resultado = $stmt->get_result();
    $origen = $resultado->num_rows > 0 ? $resultado->fetch_assoc() : null;
}

// --- PANEL DE ADMINISTRACIÓN ---
if (isset($_GET['admin']) && esAdministrador($conexion)) {
    // Gestión de productos
    if (isset($_POST['agregar_producto'])) {
        $nombre = limpiarEntrada($conexion, $_POST['nombre']);
        $descripcion = limpiarEntrada($conexion, $_POST['descripcion']);
        $precio = intval($_POST['precio']);
        $stock = intval($_POST['stock']);
        $imagen = limpiarEntrada($conexion, $_POST['imagen']);
        
        $stmt = $conexion->prepare("INSERT INTO productos (nombre, descripcion, precio, stock, imagen) VALUES (?, ?, ?, ?, ?)");
        $stmt->bind_param("ssiis", $nombre, $descripcion, $precio, $stock, $imagen);
        
        if ($stmt->execute()) {
            registrarLog($conexion, "PRODUCTO_AGREGADO", "Nuevo producto agregado: " . $nombre, $_SESSION['usuario_id']);
            echo "<script>alert('✅ Producto agregado correctamente');</script>";
        } else {
            echo "<script>alert('❌ Error al agregar producto');</script>";
        }
    }
    
    // Editar producto
    if (isset($_POST['editar_producto'])) {
        $id = intval($_POST['id']);
        $nombre = limpiarEntrada($conexion, $_POST['nombre']);
        $descripcion = limpiarEntrada($conexion, $_POST['descripcion']);
        $precio = intval($_POST['precio']);
        $stock = intval($_POST['stock']);
        $imagen = limpiarEntrada($conexion, $_POST['imagen']);
        $activo = isset($_POST['activo']) ? 1 : 0;
        
        $stmt = $conexion->prepare("UPDATE productos SET nombre = ?, descripcion = ?, precio = ?, stock = ?, imagen = ?, activo = ?, fecha_actualizacion = NOW() WHERE id = ?");
        $stmt->bind_param("ssiisii", $nombre, $descripcion, $precio, $stock, $imagen, $activo, $id);
        
        if ($stmt->execute()) {
            registrarLog($conexion, "PRODUCTO_EDITADO", "Producto editado: " . $nombre, $_SESSION['usuario_id']);
            echo "<script>alert('✅ Producto actualizado correctamente');</script>";
        } else {
            echo "<script>alert('❌ Error al actualizar producto');</script>";
        }
    }
    
    // Eliminar producto
    if (isset($_GET['eliminar_producto'])) {
        $id = intval($_GET['eliminar_producto']);
        
        $stmt = $conexion->prepare("DELETE FROM productos WHERE id = ?");
        $stmt->bind_param("i", $id);
        
        if ($stmt->execute()) {
            registrarLog($conexion, "PRODUCTO_ELIMINADO", "Producto eliminado ID: " . $id, $_SESSION['usuario_id']);
            echo "<script>alert('✅ Producto eliminado correctamente');</script>";
        } else {
            echo "<script>alert('❌ Error al eliminar producto');</script>";
        }
    }
    
    // Gestión de pedidos
    if (isset($_POST['actualizar_estado_pedido'])) {
        $pedido_id = intval($_POST['pedido_id']);
        $estado = limpiarEntrada($conexion, $_POST['estado']);
        
        $stmt = $conexion->prepare("UPDATE pedidos SET estado = ? WHERE id = ?");
        $stmt->bind_param("si", $estado, $pedido_id);
        
        if ($stmt->execute()) {
            registrarLog($conexion, "ESTADO_PEDIDO_ACTUALIZADO", "Pedido #" . $pedido_id . " actualizado a: " . $estado, $_SESSION['usuario_id']);
            echo "<script>alert('✅ Estado del pedido actualizado');</script>";
        } else {
            echo "<script>alert('❌ Error al actualizar estado');</script>";
        }
    }
    
    // Gestión de usuarios
    if (isset($_POST['actualizar_usuario'])) {
        $usuario_id = intval($_POST['usuario_id']);
        $rol = limpiarEntrada($conexion, $_POST['rol']);
        $activo = isset($_POST['activo']) ? 1 : 0;
        
        $stmt = $conexion->prepare("UPDATE usuarios SET rol = ?, activo = ? WHERE id = ?");
        $stmt->bind_param("sii", $rol, $activo, $usuario_id);
        
        if ($stmt->execute()) {
            registrarLog($conexion, "USUARIO_ACTUALIZADO", "Usuario ID: " . $usuario_id . " actualizado", $_SESSION['usuario_id']);
            echo "<script>alert('✅ Usuario actualizado correctamente');</script>";
        } else {
            echo "<script>alert('❌ Error al actualizar usuario');</script>";
        }
    }
}

// --- REGISTRO MEJORADO ---
if (isset($_POST['registrar'])) {
    $nombre = limpiarEntrada($conexion, $_POST['nombre']);
    $correo = limpiarEntrada($conexion, $_POST['correo']);
    $clave = $_POST['clave'];
    $confirmar_clave = $_POST['confirmar_clave'];

    // Validaciones
    $errores = [];

    if (strlen($nombre) < 2) {
        $errores[] = "El nombre debe tener al menos 2 caracteres";
    }

    if (!filter_var($correo, FILTER_VALIDATE_EMAIL)) {
        $errores[] = "El correo electrónico no es válido";
    }

    if (strlen($clave) < 8) {
        $errores[] = "La contraseña debe tener al menos 8 caracteres";
    }

    if ($clave !== $confirmar_clave) {
        $errores[] = "Las contraseñas no coinciden";
    }

    if (empty($errores)) {
        // Verificar si el correo ya existe
        $stmt = $conexion->prepare("SELECT id FROM usuarios WHERE correo = ?");
        $stmt->bind_param("s", $correo);
        $stmt->execute();
        $resultado = $stmt->get_result();
        
        if ($resultado->num_rows > 0) {
            echo "<script>
                alert('❌ Este correo ya está registrado');
                document.getElementById('register-tab').click();
            </script>";
        } else {
            // Hash seguro de la contraseña
            $clave_hash = password_hash($clave, PASSWORD_DEFAULT, ['cost' => 12]);
            
            $stmt = $conexion->prepare("INSERT INTO usuarios (nombre, correo, clave) VALUES (?, ?, ?)");
            $stmt->bind_param("sss", $nombre, $correo, $clave_hash);
            
            if ($stmt->execute()) {
                $usuario_id = $conexion->insert_id;
                registrarLog($conexion, "REGISTRO_EXITOSO", "Nuevo usuario registrado", $usuario_id);
                
                // Iniciar sesión automáticamente después del registro
                $_SESSION['usuario_id'] = $usuario_id;
                $_SESSION['nombre'] = $nombre;
                $_SESSION['correo'] = $correo;
                $_SESSION['rol'] = 'usuario';
                $_SESSION['login_time'] = time();
                $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'];
                $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'];
                
                // Actualizar último login
                $stmt = $conexion->prepare("UPDATE usuarios SET ultimo_login = NOW() WHERE id = ?");
                $stmt->bind_param("i", $usuario_id);
                $stmt->execute();
                
                echo "<script>
                    alert('✅ Usuario registrado correctamente. Bienvenido!');
                    setTimeout(() => { window.location.href = 'index.php'; }, 1000);
                </script>";
            } else {
                registrarLog($conexion, "ERROR_REGISTRO", "Error al registrar usuario: " . $conexion->error, null);
                echo "<script>
                    alert('❌ Error al registrar: " . $conexion->error . "');
                    document.getElementById('register-tab').click();
                </script>";
            }
        }
    } else {
        $mensaje_errores = implode('\\n', $errores);
        echo "<script>
            alert('❌ Errores en el formulario:\\n" . $mensaje_errores . "');
            document.getElementById('register-tab').click();
        </script>";
    }
}

// --- LOGIN MEJORADO ---
if (isset($_POST['login'])) {
    $correo = limpiarEntrada($conexion, $_POST['correo']);
    $clave = $_POST['clave'];
    $recordar = isset($_POST['recordar']) ? true : false;

    // Verificar si la cuenta está bloqueada
    $bloqueo_hasta = verificarBloqueo($conexion, $correo);
    if ($bloqueo_hasta) {
        $tiempo_restante = strtotime($bloqueo_hasta) - time();
        $minutos_restantes = ceil($tiempo_restante / 60);
        
        registrarLog($conexion, "INTENTO_LOGIN_BLOQUEADO", "Intento de login en cuenta bloqueada", null);
        echo "<script>
            alert('❌ Cuenta temporalmente bloqueada. Intente nuevamente en " . $minutos_restantes . " minutos');
            document.getElementById('login-tab').click();
        </script>";
    } else {
        $stmt = $conexion->prepare("SELECT id, nombre, correo, clave, rol, activo FROM usuarios WHERE correo = ?");
        $stmt->bind_param("s", $correo);
        $stmt->execute();
        $resultado = $stmt->get_result();

        if ($resultado->num_rows > 0) {
            $usuario = $resultado->fetch_assoc();
            
            // Verificar si la cuenta está activa
            if (!$usuario['activo']) {
                registrarLog($conexion, "LOGIN_CUENTA_INACTIVA", "Intento de login en cuenta inactiva", $usuario['id']);
                echo "<script>
                    alert('❌ Esta cuenta está desactivada. Contacte al administrador.');
                    document.getElementById('login-tab').click();
                </script>";
            } elseif (password_verify($clave, $usuario['clave'])) {
                // Login exitoso
                resetearIntentos($conexion, $correo);
                
                // Regenerar ID de sesión para prevenir fixation attacks
                session_regenerate_id(true);
                
                // Establecer variables de sesión
                $_SESSION['usuario_id'] = $usuario['id'];
                $_SESSION['nombre'] = $usuario['nombre'];
                $_SESSION['correo'] = $usuario['correo'];
                $_SESSION['rol'] = $usuario['rol'];
                $_SESSION['login_time'] = time();
                $_SESSION['ip_address'] = $_SERVER['REMOTE_ADDR'];
                $_SESSION['user_agent'] = $_SERVER['HTTP_USER_AGENT'];
                
                // Cookie de "recordarme"
                if ($recordar) {
                    $token = generarTokenSeguro();
                    $expiracion = time() + (30 * 24 * 60 * 60); // 30 días
                    setcookie('remember_token', $token, $expiracion, '/', '', true, true);
                    
                    // Guardar token en la base de datos
                    $stmt = $conexion->prepare("UPDATE usuarios SET token_recuperacion = ?, token_expiracion = ? WHERE id = ?");
                    $fecha_expiracion = date('Y-m-d H:i:s', $expiracion);
                    $stmt->bind_param("ssi", $token, $fecha_expiracion, $usuario['id']);
                    $stmt->execute();
                }
                
                // Actualizar último login
                $stmt = $conexion->prepare("UPDATE usuarios SET ultimo_login = NOW() WHERE id = ?");
                $stmt->bind_param("i", $usuario['id']);
                $stmt->execute();
                
                registrarLog($conexion, "LOGIN_EXITOSO", "Inicio de sesión exitoso", $usuario['id']);
                
                echo "<script>
                    alert('✅ Inicio de sesión exitoso. Bienvenido de nuevo, " . $usuario['nombre'] . "!');
                    setTimeout(() => { window.location.href = 'index.php'; }, 1000);
                </script>";
            } else {
                // Contraseña incorrecta
                $bloqueo_hasta = incrementarIntentos($conexion, $correo);
                registrarLog($conexion, "LOGIN_FALLIDO", "Contraseña incorrecta", $usuario['id']);
                
                if ($bloqueo_hasta) {
                    $tiempo_restante = strtotime($bloqueo_hasta) - time();
                    $minutos_restantes = ceil($tiempo_restante / 60);
                    echo "<script>
                        alert('⚠ Contraseña incorrecta. Demasiados intentos fallidos. Cuenta bloqueada por " . $minutos_restantes . " minutos.');
                        document.getElementById('login-tab').click();
                    </script>";
                } else {
                    echo "<script>
                        alert('⚠ Contraseña incorrecta');
                        document.getElementById('login-tab').click();
                    </script>";
                }
            }
        } else {
            registrarLog($conexion, "LOGIN_FALLIDO", "Intento de login con correo no registrado", null);
            echo "<script>
                alert('❌ No existe una cuenta con ese correo');
                document.getElementById('login-tab').click();
            </script>";
        }
    }
}

// --- RECUPERACIÓN DE CONTRASEÑA ---
if (isset($_POST['recuperar_contrasena'])) {
    $correo = limpiarEntrada($conexion, $_POST['correo_recuperacion']);
    
    $stmt = $conexion->prepare("SELECT id, nombre FROM usuarios WHERE correo = ? AND activo = TRUE");
    $stmt->bind_param("s", $correo);
    $stmt->execute();
    $resultado = $stmt->get_result();
    
    if ($resultado->num_rows > 0) {
        $usuario = $resultado->fetch_assoc();
        $token = generarTokenSeguro();
        $expiracion = date('Y-m-d H:i:s', strtotime('+1 hour'));
        
        $stmt = $conexion->prepare("UPDATE usuarios SET token_recuperacion = ?, token_expiracion = ? WHERE id = ?");
        $stmt->bind_param("ssi", $token, $expiracion, $usuario['id']);
        
        if ($stmt->execute()) {
            // En un entorno real, aquí enviarías un correo electrónico
            // Por ahora, mostramos el enlace (en producción esto NO se debe hacer)
            $enlace_recuperacion = "http://" . $_SERVER['HTTP_HOST'] . "/recuperar.php?token=" . $token;
            
            registrarLog($conexion, "SOLICITUD_RECUPERACION", "Solicitud de recuperación de contraseña", $usuario['id']);
            
            echo "<script>
                alert('✅ Se ha enviado un enlace de recuperación a tu correo.\\n\\nEnlace (solo para desarrollo): " . $enlace_recuperacion . "');
                document.getElementById('login-tab').click();
            </script>";
        }
    } else {
        echo "<script>
            alert('❌ No existe una cuenta activa con ese correo');
            document.getElementById('forgot-tab').click();
        </script>";
    }
}

// --- CARRITO DE COMPRAS MEJORADO ---
// Inicializar carrito si no existe
if (!isset($_SESSION['carrito'])) {
    $_SESSION['carrito'] = [];
}

// Agregar producto al carrito
if (isset($_POST['agregar_carrito'])) {
    $producto_id = $_POST['producto_id'];
    $producto_nombre = $_POST['producto_nombre'];
    $producto_precio = $_POST['producto_precio'];
    
    // Verificar si el producto ya está en el carrito
    $encontrado = false;
    foreach ($_SESSION['carrito'] as &$item) {
        if ($item['id'] == $producto_id) {
            $item['cantidad'] += 1;
            $encontrado = true;
            break;
        }
    }
    
    // Si no está en el carrito, agregarlo
    if (!$encontrado) {
        $_SESSION['carrito'][] = [
            'id' => $producto_id,
            'nombre' => $producto_nombre,
            'precio' => $producto_precio,
            'cantidad' => 1
        ];
    }
    
    // Guardar estado del carrito abierto
    $_SESSION['carrito_abierto'] = true;
    
    echo "<script>alert('✅ Producto agregado al carrito');</script>";
}

// Eliminar producto del carrito
if (isset($_GET['eliminar_carrito'])) {
    $index = $_GET['eliminar_carrito'];
    if (isset($_SESSION['carrito'][$index])) {
        unset($_SESSION['carrito'][$index]);
        $_SESSION['carrito'] = array_values($_SESSION['carrito']); // Reindexar array
    }
    $_SESSION['carrito_abierto'] = true;
    header("Location: index.php");
    exit();
}

// Actualizar cantidad en carrito
if (isset($_POST['actualizar_cantidad'])) {
    $index = $_POST['item_index'];
    $nueva_cantidad = $_POST['cantidad'];
    
    if (isset($_SESSION['carrito'][$index]) && $nueva_cantidad > 0) {
        $_SESSION['carrito'][$index]['cantidad'] = $nueva_cantidad;
    }
    $_SESSION['carrito_abierto'] = true;
    header("Location: index.php");
    exit();
}

// Vaciar carrito
if (isset($_GET['vaciar_carrito'])) {
    $_SESSION['carrito'] = [];
    $_SESSION['carrito_abierto'] = true;
    header("Location: index.php");
    exit();
}

// Procesar pago MEJORADO
if (isset($_POST['procesar_pago'])) {
    if (empty($_SESSION['carrito'])) {
        echo "<script>alert('❌ El carrito está vacío');</script>";
    } else {
        // Validar datos de envío
        $errores = [];
        
        if (empty($_POST['direccion'])) {
            $errores[] = "La dirección es obligatoria";
        }
        
        if (empty($_POST['ciudad'])) {
            $errores[] = "La ciudad es obligatoria";
        }
        
        if (empty($_POST['departamento'])) {
            $errores[] = "El departamento es obligatorio";
        }
        
        if (empty($_POST['telefono'])) {
            $errores[] = "El teléfono de contacto es obligatorio";
        }
        
        if (empty($_POST['metodo_pago'])) {
            $errores[] = "Debe seleccionar un método de pago";
        }
        
        if (empty($errores)) {
            // Calcular total
            $total = 0;
            foreach ($_SESSION['carrito'] as $item) {
                $total += $item['precio'] * $item['cantidad'];
            }

            // Verificar stock antes de procesar el pedido
            $stock_insuficiente = false;
            foreach ($_SESSION['carrito'] as $item) {
                $stmt = $conexion->prepare("SELECT stock FROM productos WHERE id = ?");
                $stmt->bind_param("i", $item['id']);
                $stmt->execute();
                $resultado = $stmt->get_result();
                if ($resultado->num_rows > 0) {
                    $producto = $resultado->fetch_assoc();
                    if ($producto['stock'] < $item['cantidad']) {
                        $stock_insuficiente = true;
                        break;
                    }
                }
            }

            if ($stock_insuficiente) {
                echo "<script>alert('❌ No hay suficiente stock para completar el pedido');</script>";
            } else {
                // Insertar pedido en la base de datos con datos de envío
                $usuario_id = $_SESSION['usuario_id'];
                $metodo_pago = $_POST['metodo_pago'];
                $direccion = $_POST['direccion'];
                $ciudad = $_POST['ciudad'];
                $departamento = $_POST['departamento'];
                $telefono = $_POST['telefono'];
                
                $stmt = $conexion->prepare("INSERT INTO pedidos (usuario_id, total, metodo_pago, direccion_envio, ciudad_envio, departamento_envio, telefono_contacto) VALUES (?, ?, ?, ?, ?, ?, ?)");
                $stmt->bind_param("iisssss", $usuario_id, $total, $metodo_pago, $direccion, $ciudad, $departamento, $telefono);
                $stmt->execute();
                $pedido_id = $conexion->insert_id;

                // Insertar items del pedido
                foreach ($_SESSION['carrito'] as $item) {
                    $stmt = $conexion->prepare("INSERT INTO pedido_items (pedido_id, producto_id, cantidad, precio) VALUES (?, ?, ?, ?)");
                    $stmt->bind_param("iiii", $pedido_id, $item['id'], $item['cantidad'], $item['precio']);
                    $stmt->execute();

                    // Actualizar stock
                    $stmt = $conexion->prepare("UPDATE productos SET stock = stock - ? WHERE id = ?");
                    $stmt->bind_param("ii", $item['cantidad'], $item['id']);
                    $stmt->execute();
                }

                // Registrar log de compra
                registrarLog($conexion, "COMPRA_REALIZADA", "Pedido #" . $pedido_id . " procesado exitosamente", $usuario_id);

                // Guardar pedido en sesión para mostrar confirmación
                $_SESSION['ultimo_pedido'] = [
                    'id' => $pedido_id,
                    'fecha' => date('Y-m-d H:i:s'),
                    'total' => $total,
                    'metodo_pago' => $metodo_pago,
                    'direccion' => $direccion,
                    'ciudad' => $ciudad,
                    'departamento' => $departamento,
                    'telefono' => $telefono,
                    'productos' => $_SESSION['carrito']
                ];

                // Vaciar carrito después del pago
                $_SESSION['carrito'] = [];
                unset($_SESSION['carrito_abierto']);

                echo "<script>
                    alert('✅ ¡Pago procesado exitosamente! Pedido #" . $pedido_id . "');
                    setTimeout(() => { window.location.href = 'index.php?pedido_completado=' . $pedido_id; }, 1000);
                </script>";
            }
        } else {
            $mensaje_errores = implode('\\n', $errores);
            echo "<script>alert('❌ Errores en el formulario:\\n" . $mensaje_errores . "');</script>";
        }
    }
}

// Cerrar carrito
if (isset($_GET['cerrar_carrito'])) {
    unset($_SESSION['carrito_abierto']);
    header("Location: index.php");
    exit();
}
        // --- GESTIÓN DE COMENTARIOS ---
        if (isset($_POST['agregar_comentario'])) {
            if (!isset($_SESSION['usuario_id'])) {
                echo "<script>alert('❌ Debe iniciar sesión para comentar');</script>";
            } else {
                $producto_id = intval($_POST['producto_id']);
                $comentario = limpiarEntrada($conexion, $_POST['comentario']);
                $calificacion = intval($_POST['calificacion']);

                if (empty($comentario) || $calificacion < 1 || $calificacion > 5) {
                    echo "<script>alert('❌ Complete todos los campos correctamente');</script>";
                } else {
                    // Verificar si el usuario ya comentó este producto
                    $stmt = $conexion->prepare("SELECT id FROM comentarios WHERE usuario_id = ? AND producto_id = ?");
                    $stmt->bind_param("ii", $_SESSION['usuario_id'], $producto_id);
                    $stmt->execute();
                    $resultado = $stmt->get_result();

                    if ($resultado->num_rows > 0) {
                        echo "<script>alert('❌ Ya ha comentado este producto');</script>";
                    } else {
                        $stmt = $conexion->prepare("INSERT INTO comentarios (usuario_id, producto_id, comentario, calificacion) VALUES (?, ?, ?, ?)");
                        $stmt->bind_param("iisi", $_SESSION['usuario_id'], $producto_id, $comentario, $calificacion);

                        if ($stmt->execute()) {
                            registrarLog($conexion, "COMENTARIO_AGREGADO", "Comentario agregado al producto ID: " . $producto_id, $_SESSION['usuario_id']);
                            echo "<script>alert('✅ Comentario enviado correctamente. Será revisado por un administrador antes de publicarse.');</script>";
                        } else {
                            echo "<script>alert('❌ Error al enviar comentario');</script>";
                        }
                    }
                }
            }
        }

        // Gestión de comentarios por admin
        if (isset($_GET['aprobar_comentario']) && esAdministrador($conexion)) {
            $comentario_id = intval($_GET['aprobar_comentario']);
            $stmt = $conexion->prepare("UPDATE comentarios SET aprobado = TRUE WHERE id = ?");
            $stmt->bind_param("i", $comentario_id);
            if ($stmt->execute()) {
                registrarLog($conexion, "COMENTARIO_APROBADO", "Comentario ID: " . $comentario_id . " aprobado", $_SESSION['usuario_id']);
                echo "<script>alert('✅ Comentario aprobado');</script>";
            }
        }

        if (isset($_GET['rechazar_comentario']) && esAdministrador($conexion)) {
            $comentario_id = intval($_GET['rechazar_comentario']);
            $stmt = $conexion->prepare("DELETE FROM comentarios WHERE id = ?");
            $stmt->bind_param("i", $comentario_id);
            if ($stmt->execute()) {
                registrarLog($conexion, "COMENTARIO_RECHAZADO", "Comentario ID: " . $comentario_id . " rechazado", $_SESSION['usuario_id']);
                echo "<script>alert('✅ Comentario rechazado');</script>";
            }
        }

        // --- CERRAR SESIÓN MEJORADO ---
        if (isset($_GET['logout'])) {
            if (isset($_SESSION['usuario_id'])) {
                registrarLog($conexion, "LOGOUT", "Cierre de sesión exitoso", $_SESSION['usuario_id']);
            }

            // Destruir sesión completamente
            $_SESSION = array();

            // Eliminar cookie de sesión
            if (ini_get("session.use_cookies")) {
                $params = session_get_cookie_params();
                setcookie(session_name(), '', time() - 42000,
                    $params["path"], $params["domain"],
                    $params["secure"], $params["httponly"]
                );
            }

            // Eliminar cookie de recordar
            setcookie('remember_token', '', time() - 3600, '/', '', true, true);

            session_destroy();
            header("Location: index.php?mensaje=sesion_cerrada");
            exit();
        }

// Productos de ejemplo - solo si no hay productos en la base de datos
$stmt = $conexion->prepare("SELECT COUNT(*) as total FROM productos");
$stmt->execute();
$resultado = $stmt->get_result();
$total_productos = $resultado->fetch_assoc()['total'];

if ($total_productos == 0) {
    $productos_ejemplo = [
        [
            'nombre' => 'Taza Artesanal',
            'descripcion' => 'Taza de cerámica pintada a mano con diseños únicos.',
            'precio' => 25000,
            'stock' => 10,
            'imagen' => 'fas fa-mug-hot'
        ],
        [
            'nombre' => 'Camiseta Bordada',
            'descripcion' => 'Camiseta de algodón con bordados artesanales.',
            'precio' => 45000,
            'stock' => 15,
            'imagen' => 'fas fa-tshirt'
        ],
        [
            'nombre' => 'Collar de Cerámica',
            'descripcion' => 'Collar con cuentas de cerámica pintadas a mano.',
            'precio' => 38000,
            'stock' => 8,
            'imagen' => 'fas fa-gem'
        ],
        [
            'nombre' => 'Maceta Tejida',
            'descripcion' => 'Maceta tejida a mano con materiales naturales.',
            'precio' => 32000,
            'stock' => 12,
            'imagen' => 'fas fa-home'
        ],
        [
            'nombre' => 'Bolso Artesanal',
            'descripcion' => 'Bolso tejido con fibras naturales y diseños tradicionales.',
            'precio' => 55000,
            'stock' => 5,
            'imagen' => 'fas fa-shopping-bag'
        ],
        [
            'nombre' => 'Juego de Platos',
            'descripcion' => 'Set de 4 platos de cerámica con diseño único.',
            'precio' => 89000,
            'stock' => 7,
            'imagen' => 'fas fa-utensils'
        ]
    ];
    
    foreach ($productos_ejemplo as $producto) {
        $stmt = $conexion->prepare("INSERT INTO productos (nombre, descripcion, precio, stock, imagen) VALUES (?, ?, ?, ?, ?)");
        $stmt->bind_param("ssiis", $producto['nombre'], $producto['descripcion'], $producto['precio'], $producto['stock'], $producto['imagen']);
        $stmt->execute();
    }
}

// Obtener productos de la base de datos
$stmt = $conexion->prepare("SELECT * FROM productos WHERE activo = TRUE");
$stmt->execute();
$resultado = $stmt->get_result();
$productos = [];
while ($fila = $resultado->fetch_assoc()) {
    $productos[] = $fila;
}
?>
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Alma Artesana - Artesanías Únicas</title>
    <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&family=Montserrat:wght@400;500;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        :root {
            --primary: #FF6B6B;
            --secondary: #4ECDC4;
            --accent: #FFD166;
            --dark: #1A1A2E;
            --light: #F7F7F7;
            --success: #06D6A0;
            --warning: #FFD166;
            --danger: #EF476F;
            --text: #333333;
            --text-light: #777777;
            --shadow: 0 4px 12px rgba(0, 0, 0, 0.1);
            --transition: all 0.3s ease;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Poppins', sans-serif;
            line-height: 1.6;
            color: var(--text);
            background-color: var(--light);
            overflow-x: hidden;
        }

        h1, h2, h3, h4, h5, h6 {
            font-family: 'Montserrat', sans-serif;
            font-weight: 700;
            margin-bottom: 1rem;
        }

        a {
            text-decoration: none;
            color: inherit;
        }

        ul {
            list-style: none;
        }

        button {
            cursor: pointer;
            border: none;
            outline: none;
            font-family: 'Poppins', sans-serif;
        }

        .container {
            width: 90%;
            max-width: 1200px;
            margin: 0 auto;
            padding: 0 15px;
        }

        .btn {
            display: inline-block;
            padding: 12px 24px;
            border-radius: 50px;
            font-weight: 500;
            text-align: center;
            transition: var(--transition);
            box-shadow: var(--shadow);
        }

        .btn-primary {
            background-color: var(--primary);
            color: white;
        }

        .btn-primary:hover {
            background-color: #ff5252;
            transform: translateY(-3px);
        }

        .btn-secondary {
            background-color: var(--secondary);
            color: white;
        }

        .btn-secondary:hover {
            background-color: #3dbeb6;
            transform: translateY(-3px);
        }

        .btn-accent {
            background-color: var(--accent);
            color: var(--dark);
        }

        .btn-accent:hover {
            background-color: #ffc84d;
            transform: translateY(-3px);
        }

        .btn-small {
            padding: 8px 16px;
            font-size: 0.9rem;
        }

        /* Header */
        header {
            background-color: white;
            box-shadow: var(--shadow);
            position: sticky;
            top: 0;
            z-index: 1000;
        }

        .header-container {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 15px 0;
        }

        .logo {
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .logo-icon {
            font-size: 2rem;
            color: var(--primary);
        }

        .logo-text {
            font-family: 'Montserrat', sans-serif;
            font-weight: 700;
            font-size: 1.5rem;
            color: var(--dark);
        }

        .nav-menu {
            display: flex;
            gap: 25px;
        }

        .nav-link {
            font-weight: 500;
            transition: var(--transition);
            position: relative;
        }

        .nav-link:hover {
            color: var(--primary);
        }

        .nav-link::after {
            content: '';
            position: absolute;
            bottom: -5px;
            left: 0;
            width: 0;
            height: 2px;
            background-color: var(--primary);
            transition: var(--transition);
        }

        .nav-link:hover::after {
            width: 100%;
        }

        .header-actions {
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .cart-icon, .user-icon {
            font-size: 1.2rem;
            cursor: pointer;
            transition: var(--transition);
            position: relative;
        }

        .cart-icon:hover, .user-icon:hover {
            color: var(--primary);
        }

        .cart-count {
            background-color: var(--primary);
            color: white;
            border-radius: 50%;
            width: 18px;
            height: 18px;
            font-size: 0.7rem;
            display: flex;
            align-items: center;
            justify-content: center;
            position: absolute;
            top: -8px;
            right: -8px;
        }

        .mobile-menu-btn {
            display: none;
            font-size: 1.5rem;
            cursor: pointer;
        }

        /* Hero Section */
        .hero {
            background: linear-gradient(135deg, var(--primary) 0%, var(--secondary) 100%);
            color: white;
            padding: 100px 0;
            text-align: center;
            position: relative;
            overflow: hidden;
        }

        .hero::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: url('data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 320"><path fill="%23ffffff" fill-opacity="0.1" d="M0,96L48,112C96,128,192,160,288,186.7C384,213,480,235,576,213.3C672,192,768,128,864,128C960,128,1056,192,1152,192C1248,192,1344,128,1392,96L1440,64L1440,320L1392,320C1344,320,1248,320,1152,320C1056,320,960,320,864,320C768,320,672,320,576,320C480,320,384,320,288,320C192,320,96,320,48,320L0,320Z"></path></svg>');
            background-size: cover;
            background-position: center;
        }

        .hero-content {
            position: relative;
            z-index: 1;
            max-width: 800px;
            margin: 0 auto;
        }

        .hero h1 {
            font-size: 3.5rem;
            margin-bottom: 1.5rem;
            animation: fadeInUp 1s ease;
        }

        .hero p {
            font-size: 1.2rem;
            margin-bottom: 2rem;
            animation: fadeInUp 1s ease 0.2s both;
        }

        .hero-btns {
            display: flex;
            gap: 15px;
            justify-content: center;
            animation: fadeInUp 1s ease 0.4s both;
        }

        @keyframes fadeInUp {
            from {
                opacity: 0;
                transform: translateY(30px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        /* Products Section */
        .section {
            padding: 80px 0;
        }

        .section-title {
            text-align: center;
            margin-bottom: 3rem;
            position: relative;
        }

        .section-title::after {
            content: '';
            position: absolute;
            bottom: -10px;
            left: 50%;
            transform: translateX(-50%);
            width: 80px;
            height: 4px;
            background-color: var(--primary);
            border-radius: 2px;
        }

        .products-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
            gap: 30px;
        }

        .product-card {
            background-color: white;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: var(--shadow);
            transition: var(--transition);
        }

        .product-card:hover {
            transform: translateY(-10px);
            box-shadow: 0 10px 20px rgba(0, 0, 0, 0.15);
        }

        .product-img {
            height: 200px;
            width: 100%;
            background-color: #f5f5f5;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 3rem;
            color: var(--text-light);
        }

        .product-info {
            padding: 20px;
        }

        .product-name {
            font-size: 1.2rem;
            margin-bottom: 10px;
        }

        .product-description {
            color: var(--text-light);
            font-size: 0.9rem;
            margin-bottom: 15px;
        }

        .product-price {
            font-weight: 600;
            font-size: 1.3rem;
            color: var(--primary);
            margin-bottom: 15px;
        }

        .product-actions {
            display: flex;
            justify-content: space-between;
        }

        /* About Section */
        .about-section {
            background-color: white;
            padding: 80px 0;
        }

        .about-content {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 50px;
            align-items: center;
        }

        .about-text h2 {
            color: var(--primary);
            margin-bottom: 20px;
        }

        .about-features {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 20px;
            margin-top: 30px;
        }

        .feature-item {
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .feature-icon {
            width: 50px;
            height: 50px;
            background-color: var(--primary);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-size: 1.2rem;
        }

        .about-image {
            background: linear-gradient(135deg, var(--primary) 0%, var(--secondary) 100%);
            height: 400px;
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-size: 5rem;
        }

        /* Contact Section */
        .contact-section {
            background-color: var(--light);
            padding: 80px 0;
        }

        .contact-content {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 50px;
        }

        .contact-info {
            display: flex;
            flex-direction: column;
            gap: 25px;
        }

        .contact-item {
            display: flex;
            align-items: center;
            gap: 15px;
        }

        .contact-icon {
            width: 50px;
            height: 50px;
            background-color: var(--primary);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-size: 1.2rem;
        }

        .contact-form {
            background-color: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: var(--shadow);
        }

        /* Cart Sidebar */
        .cart-sidebar {
            position: fixed;
            top: 0;
            right: -400px;
            width: 100%;
            max-width: 400px;
            height: 100vh;
            background-color: white;
            box-shadow: -5px 0 15px rgba(0, 0, 0, 0.1);
            z-index: 1100;
            transition: var(--transition);
            display: flex;
            flex-direction: column;
        }

        .cart-sidebar.active {
            right: 0;
        }

        .cart-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 20px;
            border-bottom: 1px solid #eee;
        }

        .cart-title {
            font-size: 1.5rem;
            margin: 0;
        }

        .close-cart {
            font-size: 1.5rem;
            cursor: pointer;
            transition: var(--transition);
        }

        .close-cart:hover {
            color: var(--primary);
        }

        .cart-items {
            flex: 1;
            padding: 20px;
            overflow-y: auto;
        }

        .cart-item {
            display: flex;
            gap: 15px;
            padding: 15px 0;
            border-bottom: 1px solid #eee;
        }

        .cart-item-img {
            width: 80px;
            height: 80px;
            background-color: #f5f5f5;
            border-radius: 5px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.5rem;
            color: var(--text-light);
        }

        .cart-item-details {
            flex: 1;
        }

        .cart-item-name {
            font-weight: 500;
            margin-bottom: 5px;
        }

        .cart-item-price {
            color: var(--primary);
            font-weight: 600;
        }

        .cart-item-actions {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-top: 10px;
        }

        .quantity-btn {
            width: 25px;
            height: 25px;
            border-radius: 50%;
            background-color: #f0f0f0;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: var(--transition);
        }

        .quantity-btn:hover {
            background-color: #e0e0e0;
        }

        .cart-item-quantity {
            font-weight: 500;
            margin: 0 10px;
        }

        .remove-item {
            color: var(--danger);
            cursor: pointer;
            transition: var(--transition);
            font-size: 0.9rem;
        }

        .remove-item:hover {
            color: #d32f2f;
        }

        .cart-footer {
            padding: 20px;
            border-top: 1px solid #eee;
        }

        .cart-total {
            display: flex;
            justify-content: space-between;
            font-size: 1.2rem;
            font-weight: 600;
            margin-bottom: 20px;
        }

        .checkout-btn {
            width: 100%;
            padding: 15px;
            background-color: var(--primary);
            color: white;
            border-radius: 5px;
            font-weight: 500;
            transition: var(--transition);
        }

        .checkout-btn:hover {
            background-color: #ff5252;
        }

        .empty-cart {
            text-align: center;
            padding: 40px 20px;
            color: var(--text-light);
        }

        .empty-cart i {
            font-size: 3rem;
            margin-bottom: 15px;
            color: #ddd;
        }

        /* Payment Modal MEJORADO */
        .payment-modal {
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%) scale(0.9);
            width: 90%;
            max-width: 600px;
            background-color: white;
            border-radius: 10px;
            box-shadow: var(--shadow);
            z-index: 1300;
            opacity: 0;
            visibility: hidden;
            transition: var(--transition);
        }

        .payment-modal.active {
            opacity: 1;
            visibility: visible;
            transform: translate(-50%, -50%) scale(1);
        }

        .payment-header {
            padding: 20px;
            border-bottom: 1px solid #eee;
            text-align: center;
        }

        .payment-content {
            padding: 30px;
            max-height: 70vh;
            overflow-y: auto;
        }

        .payment-summary {
            background-color: var(--light);
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
        }

        .payment-item {
            display: flex;
            justify-content: space-between;
            margin-bottom: 10px;
        }

        .payment-total {
            display: flex;
            justify-content: space-between;
            font-weight: 600;
            font-size: 1.1rem;
            border-top: 1px solid #ddd;
            padding-top: 10px;
            margin-top: 10px;
        }

        .overlay {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-color: rgba(0, 0, 0, 0.5);
            z-index: 1000;
            opacity: 0;
            visibility: hidden;
            transition: var(--transition);
        }

        .overlay.active {
            opacity: 1;
            visibility: visible;
        }

        .close-payment {
            position: absolute;
            top: 15px;
            right: 15px;
            font-size: 1.5rem;
            cursor: pointer;
            color: var(--text);
        }

        .form-group {
            margin-bottom: 20px;
        }

        .form-label {
            display: block;
            margin-bottom: 8px;
            font-weight: 500;
        }

        .form-input, .form-select {
            width: 100%;
            padding: 12px 15px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-family: 'Poppins', sans-serif;
        }

        .form-row {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 15px;
        }

        .payment-methods {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 10px;
            margin-bottom: 20px;
        }

        .payment-method {
            border: 2px solid #ddd;
            border-radius: 8px;
            padding: 15px;
            text-align: center;
            cursor: pointer;
            transition: var(--transition);
        }

        .payment-method.selected {
            border-color: var(--primary);
            background-color: rgba(255, 107, 107, 0.1);
        }

        .payment-method i {
            font-size: 2rem;
            margin-bottom: 10px;
            color: var(--primary);
        }

        /* Order Confirmation */
        .order-confirmation {
            background-color: white;
            border-radius: 10px;
            padding: 30px;
            box-shadow: var(--shadow);
            text-align: center;
            margin: 40px auto;
            max-width: 600px;
        }

        .confirmation-icon {
            font-size: 4rem;
            color: var(--success);
            margin-bottom: 20px;
        }

        .confirmation-details {
            text-align: left;
            background-color: var(--light);
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
        }

        .detail-row {
            display: flex;
            justify-content: space-between;
            margin-bottom: 10px;
            padding-bottom: 10px;
            border-bottom: 1px solid #eee;
        }

        .detail-row:last-child {
            border-bottom: none;
        }

        /* Auth Modal */
        .auth-modal {
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%) scale(0.9);
            width: 90%;
            max-width: 500px;
            background-color: white;
            border-radius: 10px;
            box-shadow: var(--shadow);
            z-index: 1200;
            opacity: 0;
            visibility: hidden;
            transition: var(--transition);
        }

        .auth-modal.active {
            opacity: 1;
            visibility: visible;
            transform: translate(-50%, -50%) scale(1);
        }

        .auth-header {
            display: flex;
            border-bottom: 1px solid #eee;
        }

        .auth-tab {
            flex: 1;
            padding: 15px;
            text-align: center;
            font-weight: 500;
            cursor: pointer;
            transition: var(--transition);
        }

        .auth-tab.active {
            color: var(--primary);
            border-bottom: 2px solid var(--primary);
        }

        .auth-content {
            padding: 30px;
        }

        .auth-form {
            display: none;
        }

        .auth-form.active {
            display: block;
            animation: fadeIn 0.5s ease;
        }

        @keyframes fadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }

        .auth-submit {
            width: 100%;
            padding: 12px;
            background-color: var(--primary);
            color: white;
            border-radius: 5px;
            font-weight: 500;
            transition: var(--transition);
        }

        .auth-submit:hover {
            background-color: #ff5252;
        }

        .close-auth {
            position: absolute;
            top: 15px;
            right: 15px;
            font-size: 1.5rem;
            cursor: pointer;
            transition: var(--transition);
        }

        .close-auth:hover {
            color: var(--primary);
        }

        /* Footer */
        footer {
            background-color: var(--dark);
            color: white;
            padding: 60px 0 30px;
        }

        .footer-content {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 40px;
            margin-bottom: 40px;
        }

        .footer-column h3 {
            font-size: 1.3rem;
            margin-bottom: 20px;
            position: relative;
        }

        .footer-column h3::after {
            content: '';
            position: absolute;
            bottom: -8px;
            left: 0;
            width: 40px;
            height: 3px;
            background-color: var(--primary);
        }

        .footer-links {
            display: flex;
            flex-direction: column;
            gap: 10px;
        }

        .footer-link {
            transition: var(--transition);
        }

        .footer-link:hover {
            color: var(--primary);
            padding-left: 5px;
        }

        .social-links {
            display: flex;
            gap: 15px;
            margin-top: 20px;
        }

        .social-link {
            width: 40px;
            height: 40px;
            border-radius: 50%;
            background-color: rgba(255, 255, 255, 0.1);
            display: flex;
            align-items: center;
            justify-content: center;
            transition: var(--transition);
        }

        .social-link:hover {
            background-color: var(--primary);
            transform: translateY(-3px);
        }

        .footer-bottom {
            text-align: center;
            padding-top: 30px;
            border-top: 1px solid rgba(255, 255, 255, 0.1);
            font-size: 0.9rem;
            color: rgba(255, 255, 255, 0.7);
        }

        /* User Info */
        .user-info {
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .user-name {
            font-weight: 500;
        }

        .logout-btn {
            background-color: var(--primary);
            color: white;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: 500;
            transition: var(--transition);
        }

        .logout-btn:hover {
            background-color: #ff5252;
        }

        /* Nuevos estilos para el sistema de autenticación mejorado */
        .password-strength {
            margin-top: 5px;
            height: 5px;
            border-radius: 5px;
            transition: all 0.3s ease;
        }
        
        .strength-weak { background-color: #ff4757; width: 25%; }
        .strength-medium { background-color: #ffa502; width: 50%; }
        .strength-strong { background-color: #2ed573; width: 100%; }
        
        .security-notice {
            background-color: #fff9c4;
            border-left: 4px solid #ffd600;
            padding: 10px 15px;
            margin: 10px 0;
            border-radius: 4px;
            font-size: 0.9rem;
        }
        
        .login-options {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin: 15px 0;
        }
        
        .remember-me {
            display: flex;
            align-items: center;
            gap: 5px;
        }
        
        .forgot-password {
            color: var(--primary);
            text-decoration: none;
            font-size: 0.9rem;
        }
        
        .forgot-password:hover {
            text-decoration: underline;
        }
        
        .user-menu {
            position: relative;
            display: inline-block;
        }
        
        .user-dropdown {
            display: none;
            position: absolute;
            right: 0;
            top: 100%;
            background: white;
            min-width: 200px;
            box-shadow: var(--shadow);
            border-radius: 8px;
            z-index: 1000;
            margin-top: 10px;
        }
        
        .user-dropdown.active {
            display: block;
            animation: fadeIn 0.3s ease;
        }
        
        .user-dropdown a {
            display: block;
            padding: 12px 15px;
            color: var(--text);
            text-decoration: none;
            border-bottom: 1px solid #eee;
            transition: var(--transition);
        }
        
        .user-dropdown a:hover {
            background-color: #f5f5f5;
            color: var(--primary);
        }
        
        .user-dropdown a:last-child {
            border-bottom: none;
            color: var(--danger);
        }
        
        .user-dropdown a:last-child:hover {
            background-color: #ffebee;
        }

        /* Estilos para el panel de administración */
        .admin-panel {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px 0;
            margin-bottom: 30px;
        }

        .admin-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .admin-stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }

        .stat-card {
            background: white;
            color: #333;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
            box-shadow: var(--shadow);
        }

        .stat-number {
            font-size: 2rem;
            font-weight: bold;
            color: var(--primary);
        }

        .admin-section {
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: var(--shadow);
        }

        .admin-table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }

        .admin-table th,
        .admin-table td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #eee;
        }

        .admin-table th {
            background-color: #f8f9fa;
            font-weight: 600;
        }

        .admin-table tr:hover {
            background-color: #f8f9fa;
        }

        .btn-admin {
            padding: 8px 16px;
            border-radius: 5px;
            font-size: 0.9rem;
            margin: 2px;
        }

        .btn-edit {
            background-color: var(--secondary);
            color: white;
        }

        .btn-delete {
            background-color: var(--danger);
            color: white;
        }

        .form-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
        }

        .form-full {
            grid-column: 1 / -1;
        }

        .tab-container {
            margin-top: 20px;
        }

        .admin-tabs {
            display: flex;
            border-bottom: 2px solid #eee;
            margin-bottom: 20px;
        }

        .admin-tab {
            padding: 15px 25px;
            cursor: pointer;
            border-bottom: 3px solid transparent;
            transition: var(--transition);
        }

        .admin-tab.active {
            border-bottom-color: var(--primary);
            color: var(--primary);
            font-weight: 600;
        }

        .tab-content {
            display: none;
        }

        .tab-content.active {
            display: block;
            animation: fadeIn 0.5s ease;
        }

        .status-badge {
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 0.8rem;
            font-weight: 500;
        }

        .status-pendiente {
            background-color: #fff3cd;
            color: #856404;
        }

        .status-procesado {
            background-color: #d1ecf1;
            color: #0c5460;
        }

        .status-cancelado {
            background-color: #f8d7da;
            color: #721c24;
        }

        .user-active {
            color: var(--success);
        }

        .user-inactive {
            color: var(--danger);
        }

        /* Responsive */
        @media (max-width: 768px) {
            .mobile-menu-btn {
                display: block;
            }
            
            .nav-menu {
                position: fixed;
                top: 70px;
                left: -100%;
                width: 80%;
                height: calc(100vh - 70px);
                background-color: white;
                flex-direction: column;
                padding: 30px;
                box-shadow: var(--shadow);
                transition: var(--transition);
                z-index: 1000;
            }
            
            .nav-menu.active {
                left: 0;
            }
            
            .hero h1 {
                font-size: 2.2rem;
            }
            
            .hero-btns {
                flex-direction: column;
                align-items: center;
            }
            
            .cart-sidebar {
                max-width: 100%;
            }
            
            .about-content,
            .contact-content {
                grid-template-columns: 1fr;
            }
            
            .about-features {
                grid-template-columns: 1fr;
            }

            .admin-tabs {
                flex-direction: column;
            }

            .admin-tab {
                padding: 10px 15px;
            }

            .form-grid {
                grid-template-columns: 1fr;
            }

            .payment-methods {
                grid-template-columns: 1fr;
            }
            
            .form-row {
                grid-template-columns: 1fr;
            }
        }

        @media (max-width: 576px) {
            .hero {
                padding: 70px 0;
            }
            
            .hero h1 {
                font-size: 1.8rem;
            }
            
            .section {
                padding: 50px 0;
            }
            
            .products-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <!-- Header Mejorado -->
    <header>
        <div class="container header-container">
            <div class="logo">
                <div class="logo-icon">
                    <i class="fas fa-hands"></i>
                </div>
                <div class="logo-text">Alma Artesana</div>
            </div>
            
            <nav>
                <ul class="nav-menu">
                    <li><a href="index.php" class="nav-link <?php echo !isset($_GET['admin']) ? 'active' : ''; ?>">Inicio</a></li>
                    <li><a href="index.php#productos" class="nav-link">Productos</a></li>
                    <li><a href="index.php#sobre-nosotros" class="nav-link">Sobre Nosotros</a></li>
                    <li><a href="index.php#contacto" class="nav-link">Contacto</a></li>
                    <?php if (esAdministrador($conexion)): ?>
                    <li><a href="?admin=1" class="nav-link" style="color: var(--danger); font-weight: bold;">
                        <i class="fas fa-crown"></i> Panel Admin
                    </a></li>
                    <?php endif; ?>
                </ul>
            </nav>
            
            <div class="header-actions">
                <div class="cart-icon-container" style="position: relative;">
                    <i class="fas fa-shopping-cart cart-icon" id="cartBtn"></i>
                    <span class="cart-count"><?php echo count($_SESSION['carrito']); ?></span>
                </div>
                
                <?php if (isset($_SESSION['nombre'])): ?>
                    <div class="user-menu">
                        <div class="user-info" id="userMenuBtn" style="cursor: pointer;">
                            <span class="user-name">
                                <i class="fas fa-user-circle"></i>
                                <?php echo htmlspecialchars($_SESSION['nombre']); ?>
                                <?php if (esAdministrador($conexion)): ?>
                                    <i class="fas fa-crown" style="color: var(--accent); margin-left: 5px;"></i>
                                <?php endif; ?>
                                <i class="fas fa-chevron-down" style="font-size: 0.8rem; margin-left: 5px;"></i>
                            </span>
                        </div>
                        <div class="user-dropdown" id="userDropdown">
                            <a href="#"><i class="fas fa-user"></i> Mi Perfil</a>
                            <a href="#"><i class="fas fa-shopping-bag"></i> Mis Pedidos</a>
                            <?php if (esAdministrador($conexion)): ?>
                            <a href="?admin=1"><i class="fas fa-crown"></i> Panel Admin</a>
                            <?php endif; ?>
                            <a href="?logout=true"><i class="fas fa-sign-out-alt"></i> Cerrar Sesión</a>
                        </div>
                    </div>
                <?php else: ?>
                    <i class="fas fa-user user-icon" id="perfilBtn"></i>
                <?php endif; ?>
                
                <div class="mobile-menu-btn">
                    <i class="fas fa-bars"></i>
                </div>
            </div>
        </div>
    </header>

    <?php if (isset($_GET['admin']) && esAdministrador($conexion)): ?>
        <!-- PANEL DE ADMINISTRACIÓN -->
        <div class="admin-panel">
            <div class="container">
                <div class="admin-header">
                    <h1><i class="fas fa-crown"></i> Panel de Administración</h1>
                    <a href="index.php" class="btn btn-accent">
                        <i class="fas fa-arrow-left"></i> Volver a la Tienda
                    </a>
                </div>
                
                <!-- Estadísticas -->
                <div class="admin-stats">
                    <?php
                    // Obtener estadísticas
                    $stats = [
                        'total_usuarios' => 0,
                        'total_productos' => 0,
                        'total_pedidos' => 0,
                        'pedidos_pendientes' => 0
                    ];
                    
                    $stmt = $conexion->prepare("SELECT COUNT(*) as total FROM usuarios");
                    $stmt->execute();
                    $resultado = $stmt->get_result();
                    $stats['total_usuarios'] = $resultado->fetch_assoc()['total'];
                    
                    $stmt = $conexion->prepare("SELECT COUNT(*) as total FROM productos");
                    $stmt->execute();
                    $resultado = $stmt->get_result();
                    $stats['total_productos'] = $resultado->fetch_assoc()['total'];
                    
                    $stmt = $conexion->prepare("SELECT COUNT(*) as total FROM pedidos");
                    $stmt->execute();
                    $resultado = $stmt->get_result();
                    $stats['total_pedidos'] = $resultado->fetch_assoc()['total'];
                    
                    $stmt = $conexion->prepare("SELECT COUNT(*) as total FROM pedidos WHERE estado = 'pendiente'");
                    $stmt->execute();
                    $resultado = $stmt->get_result();
                    $stats['pedidos_pendientes'] = $resultado->fetch_assoc()['total'];
                    ?>
                    
                    <div class="stat-card">
                        <div class="stat-number"><?php echo $stats['total_usuarios']; ?></div>
                        <div>Usuarios Registrados</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-number"><?php echo $stats['total_productos']; ?></div>
                        <div>Productos Activos</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-number"><?php echo $stats['total_pedidos']; ?></div>
                        <div>Total Pedidos</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-number"><?php echo $stats['pedidos_pendientes']; ?></div>
                        <div>Pedidos Pendientes</div>
                    </div>
                </div>
            </div>
        </div>

        <div class="container">
            <!-- Pestañas del Panel Admin -->
            <div class="admin-tabs">
                <div class="admin-tab active" data-tab="productos">Gestión de Productos</div>
                <div class="admin-tab" data-tab="pedidos">Gestión de Pedidos</div>
                <div class="admin-tab" data-tab="usuarios">Gestión de Usuarios</div>
                <div class="admin-tab" data-tab="comentarios">Comentarios</div>
                <div class="admin-tab" data-tab="logs">Logs de Seguridad</div>
            </div>

            <!-- Contenido de las pestañas -->
            <div class="tab-container">
                <!-- Gestión de Productos -->
                <div class="tab-content active" id="productos-tab">
                    <div class="admin-section">
                        <h3><i class="fas fa-plus-circle"></i> Agregar Nuevo Producto</h3>
                        <form method="POST" class="form-grid">
                            <div class="form-group">
                                <label class="form-label">Nombre del Producto</label>
                                <input type="text" class="form-input" name="nombre" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Precio</label>
                                <input type="number" class="form-input" name="precio" min="0" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Stock</label>
                                <input type="number" class="form-input" name="stock" min="0" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label">Icono (Font Awesome)</label>
                                <input type="text" class="form-input" name="imagen" placeholder="fas fa-icon" required>
                            </div>
                            <div class="form-group form-full">
                                <label class="form-label">Descripción</label>
                                <textarea class="form-input" name="descripcion" rows="3" required></textarea>
                            </div>
                            <div class="form-full">
                                <button type="submit" name="agregar_producto" class="btn btn-primary">
                                    <i class="fas fa-save"></i> Guardar Producto
                                </button>
                            </div>
                        </form>
                    </div>

                    <div class="admin-section">
                        <h3><i class="fas fa-boxes"></i> Lista de Productos</h3>
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Nombre</th>
                                    <th>Precio</th>
                                    <th>Stock</th>
                                    <th>Estado</th>
                                    <th>Acciones</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                $stmt = $conexion->prepare("SELECT * FROM productos ORDER BY id DESC");
                                $stmt->execute();
                                $resultado = $stmt->get_result();
                                
                                while ($producto = $resultado->fetch_assoc()):
                                ?>
                                <tr>
                                    <td><?php echo $producto['id']; ?></td>
                                    <td><?php echo htmlspecialchars($producto['nombre']); ?></td>
                                    <td>$<?php echo number_format($producto['precio'], 0, ',', '.'); ?></td>
                                    <td><?php echo $producto['stock']; ?></td>
                                    <td>
                                        <?php if ($producto['activo']): ?>
                                            <span class="user-active"><i class="fas fa-check-circle"></i> Activo</span>
                                        <?php else: ?>
                                            <span class="user-inactive"><i class="fas fa-times-circle"></i> Inactivo</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <button class="btn btn-admin btn-edit" onclick="editarProducto(<?php echo $producto['id']; ?>)">
                                            <i class="fas fa-edit"></i> Editar
                                        </button>
                                        <a href="?admin=1&eliminar_producto=<?php echo $producto['id']; ?>" 
                                           class="btn btn-admin btn-delete"
                                           onclick="return confirm('¿Está seguro de eliminar este producto?')">
                                            <i class="fas fa-trash"></i> Eliminar
                                        </a>
                                    </td>
                                </tr>
                                <?php endwhile; ?>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Gestión de Pedidos -->
                <div class="tab-content" id="pedidos-tab">
                    <div class="admin-section">
                        <h3><i class="fas fa-shopping-bag"></i> Pedidos Recientes</h3>
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>ID Pedido</th>
                                    <th>Usuario</th>
                                    <th>Total</th>
                                    <th>Estado</th>
                                    <th>Fecha</th>
                                    <th>Método Pago</th>
                                    <th>Acciones</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                $stmt = $conexion->prepare("
                                    SELECT p.*, u.nombre as usuario_nombre 
                                    FROM pedidos p 
                                    JOIN usuarios u ON p.usuario_id = u.id 
                                    ORDER BY p.fecha DESC
                                ");
                                $stmt->execute();
                                $resultado = $stmt->get_result();
                                
                                while ($pedido = $resultado->fetch_assoc()):
                                ?>
                                <tr>
                                    <td>#<?php echo $pedido['id']; ?></td>
                                    <td><?php echo htmlspecialchars($pedido['usuario_nombre']); ?></td>
                                    <td>$<?php echo number_format($pedido['total'], 0, ',', '.'); ?></td>
                                    <td>
                                        <span class="status-badge status-<?php echo $pedido['estado']; ?>">
                                            <?php echo ucfirst($pedido['estado']); ?>
                                        </span>
                                    </td>
                                    <td><?php echo date('d/m/Y H:i', strtotime($pedido['fecha'])); ?></td>
                                    <td>
                                        <?php 
                                        $metodos = [
                                            'tarjeta_credito' => 'Tarjeta Crédito',
                                            'tarjeta_debito' => 'Tarjeta Débito',
                                            'paypal' => 'PayPal'
                                        ];
                                        echo $metodos[$pedido['metodo_pago']];
                                        ?>
                                    </td>
                                    <td>
                                        <form method="POST" style="display: inline;">
                                            <input type="hidden" name="pedido_id" value="<?php echo $pedido['id']; ?>">
                                            <select name="estado" onchange="this.form.submit()" style="padding: 5px; border-radius: 5px; border: 1px solid #ddd;">
                                                <option value="pendiente" <?php echo $pedido['estado'] == 'pendiente' ? 'selected' : ''; ?>>Pendiente</option>
                                                <option value="procesado" <?php echo $pedido['estado'] == 'procesado' ? 'selected' : ''; ?>>Procesado</option>
                                                <option value="enviado" <?php echo $pedido['estado'] == 'enviado' ? 'selected' : ''; ?>>Enviado</option>
                                                <option value="completado" <?php echo $pedido['estado'] == 'completado' ? 'selected' : ''; ?>>Completado</option>
                                                <option value="cancelado" <?php echo $pedido['estado'] == 'cancelado' ? 'selected' : ''; ?>>Cancelado</option>
                                            </select>
                                            <input type="hidden" name="actualizar_estado_pedido" value="1">
                                        </form>
                                    </td>
                                </tr>
                                <?php endwhile; ?>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Gestión de Usuarios -->
                <div class="tab-content" id="usuarios-tab">
                    <div class="admin-section">
                        <h3><i class="fas fa-users"></i> Gestión de Usuarios</h3>
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Nombre</th>
                                    <th>Email</th>
                                    <th>Rol</th>
                                    <th>Estado</th>
                                    <th>Registro</th>
                                    <th>Acciones</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                $stmt = $conexion->prepare("SELECT * FROM usuarios ORDER BY id DESC");
                                $stmt->execute();
                                $resultado = $stmt->get_result();

                                while ($usuario = $resultado->fetch_assoc()):
                                ?>
                                <tr>
                                    <td><?php echo $usuario['id']; ?></td>
                                    <td><?php echo htmlspecialchars($usuario['nombre']); ?></td>
                                    <td><?php echo htmlspecialchars($usuario['correo']); ?></td>
                                    <td>
                                        <form method="POST" style="display: inline;">
                                            <input type="hidden" name="usuario_id" value="<?php echo $usuario['id']; ?>">
                                            <select name="rol" onchange="this.form.submit()" style="padding: 5px; border-radius: 5px; border: 1px solid #ddd;">
                                                <option value="usuario" <?php echo $usuario['rol'] == 'usuario' ? 'selected' : ''; ?>>Usuario</option>
                                                <option value="admin" <?php echo $usuario['rol'] == 'admin' ? 'selected' : ''; ?>>Administrador</option>
                                            </select>
                                            <input type="hidden" name="actualizar_usuario" value="1">
                                        </form>
                                    </td>
                                    <td>
                                        <form method="POST" style="display: inline;">
                                            <input type="hidden" name="usuario_id" value="<?php echo $usuario['id']; ?>">
                                            <input type="hidden" name="rol" value="<?php echo $usuario['rol']; ?>">
                                            <label style="display: flex; align-items: center; gap: 5px;">
                                                <input type="checkbox" name="activo" <?php echo $usuario['activo'] ? 'checked' : ''; ?> onchange="this.form.submit()">
                                                Activo
                                            </label>
                                            <input type="hidden" name="actualizar_usuario" value="1">
                                        </form>
                                    </td>
                                    <td><?php echo date('d/m/Y', strtotime($usuario['fecha_registro'])); ?></td>
                                    <td>
                                        <?php if ($usuario['id'] != $_SESSION['usuario_id']): ?>
                                        <a href="#" class="btn btn-admin btn-delete">
                                            <i class="fas fa-ban"></i> Bloquear
                                        </a>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php endwhile; ?>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Gestión de Comentarios -->
                <div class="tab-content" id="comentarios-tab">
                    <div class="admin-section">
                        <h3><i class="fas fa-comments"></i> Gestión de Comentarios</h3>
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>ID</th>
                                    <th>Usuario</th>
                                    <th>Producto</th>
                                    <th>Comentario</th>
                                    <th>Calificación</th>
                                    <th>Estado</th>
                                    <th>Fecha</th>
                                    <th>Acciones</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                $stmt = $conexion->prepare("
                                    SELECT c.*, u.nombre as usuario_nombre, p.nombre as producto_nombre
                                    FROM comentarios c
                                    JOIN usuarios u ON c.usuario_id = u.id
                                    LEFT JOIN productos p ON c.producto_id = p.id
                                    ORDER BY c.fecha DESC
                                ");
                                $stmt->execute();
                                $resultado = $stmt->get_result();

                                while ($comentario = $resultado->fetch_assoc()):
                                ?>
                                <tr>
                                    <td><?php echo $comentario['id']; ?></td>
                                    <td><?php echo htmlspecialchars($comentario['usuario_nombre']); ?></td>
                                    <td><?php echo $comentario['producto_nombre'] ? htmlspecialchars($comentario['producto_nombre']) : 'Producto eliminado'; ?></td>
                                    <td><?php echo htmlspecialchars(substr($comentario['comentario'], 0, 50)) . (strlen($comentario['comentario']) > 50 ? '...' : ''); ?></td>
                                    <td>
                                        <div class="rating">
                                            <?php for ($i = 1; $i <= 5; $i++): ?>
                                                <i class="fas fa-star" style="color: <?php echo $i <= $comentario['calificacion'] ? '#ffd166' : '#ddd'; ?>;"></i>
                                            <?php endfor; ?>
                                        </div>
                                    </td>
                                    <td>
                                        <?php if ($comentario['aprobado']): ?>
                                            <span class="status-badge status-procesado">Aprobado</span>
                                        <?php else: ?>
                                            <span class="status-badge status-pendiente">Pendiente</span>
                                        <?php endif; ?>
                                    </td>
                                    <td><?php echo date('d/m/Y H:i', strtotime($comentario['fecha'])); ?></td>
                                    <td>
                                        <?php if (!$comentario['aprobado']): ?>
                                            <a href="?admin=1&aprobar_comentario=<?php echo $comentario['id']; ?>" class="btn btn-admin btn-edit" title="Aprobar comentario">
                                                <i class="fas fa-check"></i> Aprobar
                                            </a>
                                        <?php endif; ?>
                                        <a href="?admin=1&rechazar_comentario=<?php echo $comentario['id']; ?>" class="btn btn-admin btn-delete" title="Rechazar comentario" onclick="return confirm('¿Está seguro de rechazar este comentario?')">
                                            <i class="fas fa-times"></i> Rechazar
                                        </a>
                                    </td>
                                </tr>
                                <?php endwhile; ?>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Logs de Seguridad -->
                <div class="tab-content" id="logs-tab">
                    <div class="admin-section">
                        <h3><i class="fas fa-shield-alt"></i> Logs de Seguridad</h3>
                        <table class="admin-table">
                            <thead>
                                <tr>
                                    <th>Fecha</th>
                                    <th>Usuario</th>
                                    <th>Tipo Evento</th>
                                    <th>Descripción</th>
                                    <th>IP</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php
                                $stmt = $conexion->prepare("
                                    SELECT l.*, u.nombre as usuario_nombre 
                                    FROM logs_seguridad l 
                                    LEFT JOIN usuarios u ON l.usuario_id = u.id 
                                    ORDER BY l.fecha DESC 
                                    LIMIT 50
                                ");
                                $stmt->execute();
                                $resultado = $stmt->get_result();
                                
                                while ($log = $resultado->fetch_assoc()):
                                ?>
                                <tr>
                                    <td><?php echo date('d/m/Y H:i', strtotime($log['fecha'])); ?></td>
                                    <td><?php echo $log['usuario_nombre'] ? htmlspecialchars($log['usuario_nombre']) : 'Sistema'; ?></td>
                                    <td>
                                        <span style="padding: 3px 8px; border-radius: 4px; font-size: 0.8rem; 
                                            background-color: <?php 
                                                if (strpos($log['tipo_evento'], 'EXITOSO') !== false) echo '#d4edda'; 
                                                elseif (strpos($log['tipo_evento'], 'FALLIDO') !== false) echo '#f8d7da';
                                                elseif (strpos($log['tipo_evento'], 'ERROR') !== false) echo '#fff3cd';
                                                else echo '#d1ecf1';
                                            ?>; 
                                            color: <?php 
                                                if (strpos($log['tipo_evento'], 'EXITOSO') !== false) echo '#155724'; 
                                                elseif (strpos($log['tipo_evento'], 'FALLIDO') !== false) echo '#721c24';
                                                elseif (strpos($log['tipo_evento'], 'ERROR') !== false) echo '#856404';
                                                else echo '#0c5460';
                                            ?>;">
                                            <?php echo $log['tipo_evento']; ?>
                                        </span>
                                    </td>
                                    <td><?php echo htmlspecialchars($log['descripcion']); ?></td>
                                    <td><?php echo htmlspecialchars($log['ip_address']); ?></td>
                                </tr>
                                <?php endwhile; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>

    <?php else: ?>
        <!-- CONTENIDO NORMAL DE LA TIENDA -->

        <!-- Hero Section -->
        <section class="hero">
            <div class="container hero-content">
                <h1>Artesanías Hechas con Alma</h1>
                <p>Descubre piezas únicas creadas por artesanos talentosos. Cada artículo cuenta una historia y lleva consigo el espíritu de su creador.</p>
                <div class="hero-btns">
                    <a href="#productos" class="btn btn-primary">Explorar Productos</a>
                    <a href="#sobre-nosotros" class="btn btn-accent">Conoce Nuestra Historia</a>
                </div>
            </div>
        </section>

        <!-- Products Section -->
        <section class="section" id="productos">
            <div class="container">
                <h2 class="section-title">Nuestros Productos Destacados</h2>
                <div class="products-grid">
                    <?php foreach ($productos as $producto): ?>
                    <div class="product-card">
                        <div class="product-img">
                            <i class="<?php echo $producto['imagen']; ?>"></i>
                        </div>
                        <div class="product-info">
                            <h3 class="product-name"><?php echo $producto['nombre']; ?></h3>
                            <p class="product-description"><?php echo $producto['descripcion']; ?></p>
                            <div class="product-price">$<?php echo number_format($producto['precio'], 0, ',', '.'); ?></div>
                            <div class="product-actions">
                                <form method="POST" style="width: 100%;">
                                    <input type="hidden" name="producto_id" value="<?php echo $producto['id']; ?>">
                                    <input type="hidden" name="producto_nombre" value="<?php echo $producto['nombre']; ?>">
                                    <input type="hidden" name="producto_precio" value="<?php echo $producto['precio']; ?>">
                                    <button type="submit" name="agregar_carrito" class="btn btn-primary btn-small">Agregar al Carrito</button>
                                </form>
                            </div>

                            <!-- Comentarios del producto -->
                            <div class="product-comments" style="margin-top: 20px; padding-top: 15px; border-top: 1px solid #eee;">
                                <h4 style="font-size: 1rem; margin-bottom: 10px;">Comentarios</h4>

                                <!-- Mostrar comentarios aprobados -->
                                <?php
                                $stmt_comentarios = $conexion->prepare("SELECT c.*, u.nombre as usuario_nombre FROM comentarios c JOIN usuarios u ON c.usuario_id = u.id WHERE c.producto_id = ? AND c.aprobado = TRUE ORDER BY c.fecha DESC");
                                $stmt_comentarios->bind_param("i", $producto['id']);
                                $stmt_comentarios->execute();
                                $resultado_comentarios = $stmt_comentarios->get_result();
                                ?>

                                <?php if ($resultado_comentarios->num_rows > 0): ?>
                                    <div class="comments-list" style="margin-bottom: 15px;">
                                        <?php while ($comentario = $resultado_comentarios->fetch_assoc()): ?>
                                            <div class="comment-item" style="background: #f8f9fa; padding: 10px; border-radius: 5px; margin-bottom: 10px;">
                                                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 5px;">
                                                    <strong><?php echo htmlspecialchars($comentario['usuario_nombre']); ?></strong>
                                                    <div class="rating">
                                                        <?php for ($i = 1; $i <= 5; $i++): ?>
                                                            <i class="fas fa-star" style="color: <?php echo $i <= $comentario['calificacion'] ? '#ffd166' : '#ddd'; ?>;"></i>
                                                        <?php endfor; ?>
                                                    </div>
                                                </div>
                                                <p style="margin: 0; font-size: 0.9rem;"><?php echo htmlspecialchars($comentario['comentario']); ?></p>
                                                <small style="color: #777;"><?php echo date('d/m/Y', strtotime($comentario['fecha'])); ?></small>
                                            </div>
                                        <?php endwhile; ?>
                                    </div>
                                <?php else: ?>
                                    <p style="font-size: 0.9rem; color: #777; margin-bottom: 15px;">Aún no hay comentarios para este producto.</p>
                                <?php endif; ?>

                                <!-- Formulario para agregar comentario -->
                                <?php if (isset($_SESSION['usuario_id'])): ?>
                                    <form method="POST" class="comment-form">
                                        <input type="hidden" name="producto_id" value="<?php echo $producto['id']; ?>">
                                        <div style="margin-bottom: 10px;">
                                            <label style="display: block; font-size: 0.9rem; margin-bottom: 5px;">Calificación:</label>
                                            <div class="rating-input">
                                                <?php for ($i = 1; $i <= 5; $i++): ?>
                                                    <input type="radio" name="calificacion" value="<?php echo $i; ?>" id="star<?php echo $producto['id']; ?>-<?php echo $i; ?>" required>
                                                    <label for="star<?php echo $producto['id']; ?>-<?php echo $i; ?>" style="color: #ddd; cursor: pointer;"><i class="fas fa-star"></i></label>
                                                <?php endfor; ?>
                                            </div>
                                        </div>
                                        <div style="margin-bottom: 10px;">
                                            <textarea name="comentario" placeholder="Escribe tu comentario..." rows="3" style="width: 100%; padding: 8px; border: 1px solid #ddd; border-radius: 5px; resize: vertical;" required></textarea>
                                        </div>
                                        <button type="submit" name="agregar_comentario" class="btn btn-accent btn-small" style="width: 100%;">Enviar Comentario</button>
                                    </form>
                                <?php else: ?>
                                    <p style="font-size: 0.9rem; color: #777;"><i class="fas fa-lock"></i> <a href="#" onclick="document.getElementById('perfilBtn').click();">Inicia sesión</a> para dejar un comentario.</p>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>
            </div>
        </section>

        <!-- About Section -->
        <section class="about-section" id="sobre-nosotros">
            <div class="container">
                <h2 class="section-title">Sobre Nosotros</h2>
                <div class="about-content">
                    <div class="about-text">
                        <h2>Nuestra Historia</h2>
                        <p>Alma Artesana nació del sueño de preservar y promover las técnicas artesanales tradicionales que han sido transmitidas de generación en generación. Creemos en el valor de lo hecho a mano, en la belleza de lo imperfecto y en la historia que cada pieza lleva consigo.</p>
                        <p>Cada producto que encuentras en nuestra tienda ha sido creado con amor, dedicación y el más alto nivel de artesanía por talentosos artesanos locales que ponen su alma en cada creación.</p>
                        
                        <div class="about-features">
                            <div class="feature-item">
                                <div class="feature-icon">
                                    <i class="fas fa-heart"></i>
                                </div>
                                <div>
                                    <h4>Hecho con Amor</h4>
                                    <p>Cada pieza es única y especial</p>
                                </div>
                            </div>
                            <div class="feature-item">
                                <div class="feature-icon">
                                    <i class="fas fa-leaf"></i>
                                </div>
                                <div>
                                    <h4>Materiales Naturales</h4>
                                    <p>Utilizamos recursos sostenibles</p>
                                </div>
                            </div>
                            <div class="feature-item">
                                <div class="feature-icon">
                                    <i class="fas fa-hands-helping"></i>
                                </div>
                                <div>
                                    <h4>Comercio Justo</h4>
                                    <p>Apoyamos a artesanos locales</p>
                                </div>
                            </div>
                            <div class="feature-item">
                                <div class="feature-icon">
                                    <i class="fas fa-award"></i>
                                </div>
                                <div>
                                    <h4>Calidad Garantizada</h4>
                                    <p>Productos duraderos y únicos</p>
                                </div>
                            </div>
                        </div>
                    </div>
                    <div class="about-image">
                        <i class="fas fa-hands"></i>
                    </div>
                </div>
            </div>
        </section>

        <!-- Contact Section -->
        <section class="contact-section" id="contacto">
            <div class="container">
                <h2 class="section-title">Contáctanos</h2>
                <div class="contact-content">
                    <div class="contact-info">
                        <div class="contact-item">
                            <div class="contact-icon">
                                <i class="fas fa-map-marker-alt"></i>
                            </div>
                            <div>
                                <h4>Dirección</h4>
                                <p>Calle Artesanal 123<br>Centro Histórico<br>Ciudad, Colombia</p>
                            </div>
                        </div>
                        <div class="contact-item">
                            <div class="contact-icon">
                                <i class="fas fa-phone"></i>
                            </div>
                            <div>
                                <h4>Teléfono</h4>
                                <p>+57 300 123 4567<br>+57 601 456 7890</p>
                            </div>
                        </div>
                        <div class="contact-item">
                            <div class="contact-icon">
                                <i class="fas fa-envelope"></i>
                            </div>
                            <div>
                                <h4>Email</h4>
                                <p>info@almaartesana.com<br>ventas@almaartesana.com</p>
                            </div>
                        </div>
                        <div class="contact-item">
                            <div class="contact-icon">
                                <i class="fas fa-clock"></i>
                            </div>
                            <div>
                                <h4>Horario de Atención</h4>
                                <p>Lunes a Viernes: 9am - 6pm<br>Sábados: 10am - 2pm</p>
                            </div>
                        </div>
                    </div>
                    <div class="contact-form">
                        <h3>Envíanos un Mensaje</h3>
                        <form>
                            <div class="form-group">
                                <label class="form-label" for="contact-name">Nombre Completo</label>
                                <input type="text" class="form-input" id="contact-name" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="contact-email">Correo Electrónico</label>
                                <input type="email" class="form-input" id="contact-email" required>
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="contact-message">Mensaje</label>
                                <textarea class="form-input" id="contact-message" rows="5" required></textarea>
                            </div>
                            <button type="submit" class="auth-submit">Enviar Mensaje</button>
                        </form>
                    </div>
                </div>
            </div>
        </section>

    <?php endif; ?>

    <!-- Cart Sidebar -->
    <div class="cart-sidebar <?php echo isset($_SESSION['carrito_abierto']) ? 'active' : ''; ?>" id="cartSidebar">
        <div class="cart-header">
            <h3 class="cart-title">Tu Carrito</h3>
            <a href="?cerrar_carrito=true" class="close-cart">
                <i class="fas fa-times"></i>
            </a>
        </div>
        <div class="cart-items">
            <?php if (empty($_SESSION['carrito'])): ?>
                <div class="empty-cart">
                    <i class="fas fa-shopping-cart"></i>
                    <p>Tu carrito está vacío</p>
                </div>
            <?php else: ?>
                <?php 
                $total = 0;
                foreach ($_SESSION['carrito'] as $index => $item): 
                    $subtotal = $item['precio'] * $item['cantidad'];
                    $total += $subtotal;
                ?>
                <div class="cart-item">
                    <div class="cart-item-img">
                        <i class="fas fa-box"></i>
                    </div>
                    <div class="cart-item-details">
                        <div class="cart-item-name"><?php echo $item['nombre']; ?></div>
                        <div class="cart-item-price">$<?php echo number_format($item['precio'], 0, ',', '.'); ?></div>
                        <div class="cart-item-actions">
                            <form method="POST" style="display: flex; align-items: center; gap: 10px;">
                                <input type="hidden" name="item_index" value="<?php echo $index; ?>">
                                <input type="hidden" name="actualizar_cantidad" value="1">
                                <div class="quantity-btn" onclick="this.parentNode.querySelector('input[name=cantidad]').value = parseInt(this.parentNode.querySelector('input[name=cantidad]').value) - 1; this.parentNode.submit();">-</div>
                                <input type="number" name="cantidad" value="<?php echo $item['cantidad']; ?>" min="1" style="width: 50px; text-align: center; border: 1px solid #ddd; border-radius: 5px; padding: 5px;" onchange="this.form.submit()">
                                <div class="quantity-btn" onclick="this.parentNode.querySelector('input[name=cantidad]').value = parseInt(this.parentNode.querySelector('input[name=cantidad]').value) + 1; this.parentNode.submit();">+</div>
                            </form>
                            <a href="?eliminar_carrito=<?php echo $index; ?>" class="remove-item">Eliminar</a>
                        </div>
                    </div>
                </div>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>
        <?php if (!empty($_SESSION['carrito'])): ?>
        <div class="cart-footer">
            <div class="cart-total">
                <span>Total:</span>
                <span class="total-amount">$<?php echo number_format($total, 0, ',', '.'); ?></span>
            </div>
            <?php if (isset($_SESSION['nombre'])): ?>
                <button class="checkout-btn" id="checkoutBtn">Proceder al Pago</button>
            <?php else: ?>
                <button class="checkout-btn" onclick="document.getElementById('perfilBtn').click();">Iniciar Sesión para Comprar</button>
            <?php endif; ?>
            <a href="?vaciar_carrito=true" style="display: block; text-align: center; margin-top: 10px; color: var(--danger);">Vaciar Carrito</a>
        </div>
        <?php endif; ?>
    </div>

    <!-- Payment Modal MEJORADO -->
    <div class="payment-modal" id="paymentModal">
        <div class="close-payment" id="closePayment">
            <i class="fas fa-times"></i>
        </div>
        <div class="payment-header">
            <h3>Finalizar Compra</h3>
        </div>
        <div class="payment-content">
            <div class="payment-summary">
                <h4>Resumen del Pedido</h4>
                <?php 
                $total = 0;
                foreach ($_SESSION['carrito'] as $item): 
                    $subtotal = $item['precio'] * $item['cantidad'];
                    $total += $subtotal;
                ?>
                <div class="payment-item">
                    <span><?php echo $item['nombre']; ?> x<?php echo $item['cantidad']; ?></span>
                    <span>$<?php echo number_format($subtotal, 0, ',', '.'); ?></span>
                </div>
                <?php endforeach; ?>
                <div class="payment-total">
                    <span>Total a Pagar:</span>
                    <span>$<?php echo number_format($total, 0, ',', '.'); ?></span>
                </div>
            </div>
            
            <form method="POST" id="paymentForm">
                <h4>Información de Envío</h4>
                
                <div class="form-group">
                    <label class="form-label">Dirección Completa</label>
                    <input type="text" class="form-input" name="direccion" placeholder="Calle, número, barrio" required>
                </div>
                
                <div class="form-row">
                    <div class="form-group">
                        <label class="form-label">Departamento</label>
                        <select class="form-select" name="departamento" id="departamento" required onchange="actualizarCiudades()">
                            <option value="">Seleccione un departamento</option>
                            <?php foreach ($colombia as $depto => $ciudades): ?>
                                <option value="<?php echo $depto; ?>"><?php echo $depto; ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    
                    <div class="form-group">
                        <label class="form-label">Ciudad</label>
                        <select class="form-select" name="ciudad" id="ciudad" required>
                            <option value="">Seleccione una ciudad</option>
                        </select>
                    </div>
                </div>
                
                <div class="form-group">
                    <label class="form-label">Teléfono de Contacto</label>
                    <input type="tel" class="form-input" name="telefono" placeholder="+57 300 123 4567" required>
                </div>
                
                <h4>Método de Pago</h4>
                <div class="payment-methods">
                    <div class="payment-method" data-method="tarjeta_credito">
                        <i class="fab fa-cc-mastercard"></i>
                        <div>Tarjeta Crédito</div>
                    </div>
                    <div class="payment-method" data-method="tarjeta_debito">
                        <i class="fas fa-credit-card"></i>
                        <div>Tarjeta Débito</div>
                    </div>
                    <div class="payment-method" data-method="paypal">
                        <i class="fab fa-paypal"></i>
                        <div>PayPal</div>
                    </div>
                </div>
                <input type="hidden" name="metodo_pago" id="metodo_pago" required>
                
                <div id="tarjetaInfo" style="display: none;">
                    <h4>Información de la Tarjeta</h4>
                    <div class="form-group">
                        <label class="form-label">Número de Tarjeta</label>
                        <input type="text" class="form-input" placeholder="1234 5678 9012 3456" maxlength="19">
                    </div>
                    
                    <div class="form-row">
                        <div class="form-group">
                            <label class="form-label">Fecha de Expiración</label>
                            <input type="text" class="form-input" placeholder="MM/AA" maxlength="5">
                        </div>
                        <div class="form-group">
                            <label class="form-label">CVV</label>
                            <input type="text" class="form-input" placeholder="123" maxlength="3">
                        </div>
                    </div>
                    
                    <div class="form-group">
                        <label class="form-label">Nombre en la Tarjeta</label>
                        <input type="text" class="form-input" placeholder="JUAN PEREZ">
                    </div>
                </div>
                
                <div id="paypalInfo" style="display: none; text-align: center; padding: 20px; background: #f8f9fa; border-radius: 8px;">
                    <p>Será redirigido a PayPal para completar su pago de manera segura</p>
                </div>
                
                <button type="submit" name="procesar_pago" class="btn btn-primary" style="width: 100%; margin-top: 20px;">
                    <i class="fas fa-lock"></i> Pagar $<?php echo number_format($total, 0, ',', '.'); ?>
                </button>
            </form>
        </div>
    </div>

    <!-- Order Confirmation -->
    <?php if (isset($_GET['pedido_completado']) && isset($_SESSION['ultimo_pedido'])): ?>
    <div class="overlay active">
        <div class="order-confirmation">
            <div class="confirmation-icon">
                <i class="fas fa-check-circle"></i>
            </div>
            <h2>¡Pedido Completado!</h2>
            <p>Gracias por su compra. Su pedido ha sido procesado exitosamente.</p>
            
            <div class="confirmation-details">
                <div class="detail-row">
                    <strong>Número de Pedido:</strong>
                    <span>#<?php echo $_SESSION['ultimo_pedido']['id']; ?></span>
                </div>
                <div class="detail-row">
                    <strong>Fecha:</strong>
                    <span><?php echo date('d/m/Y H:i', strtotime($_SESSION['ultimo_pedido']['fecha'])); ?></span>
                </div>
                <div class="detail-row">
                    <strong>Total:</strong>
                    <span>$<?php echo number_format($_SESSION['ultimo_pedido']['total'], 0, ',', '.'); ?></span>
                </div>
                <div class="detail-row">
                    <strong>Método de Pago:</strong>
                    <span>
                        <?php 
                        $metodos = [
                            'tarjeta_credito' => 'Tarjeta de Crédito',
                            'tarjeta_debito' => 'Tarjeta de Débito',
                            'paypal' => 'PayPal'
                        ];
                        echo $metodos[$_SESSION['ultimo_pedido']['metodo_pago']];
                        ?>
                    </span>
                </div>
                <div class="detail-row">
                    <strong>Dirección de Envío:</strong>
                    <span><?php echo $_SESSION['ultimo_pedido']['direccion']; ?>, <?php echo $_SESSION['ultimo_pedido']['ciudad']; ?>, <?php echo $_SESSION['ultimo_pedido']['departamento']; ?></span>
                </div>
                <div class="detail-row">
                    <strong>Teléfono de Contacto:</strong>
                    <span><?php echo $_SESSION['ultimo_pedido']['telefono']; ?></span>
                </div>
            </div>
            
            <a href="index.php" class="btn btn-primary">Continuar Comprando</a>
        </div>
    </div>
    <?php unset($_SESSION['ultimo_pedido']); ?>
    <?php endif; ?>

    <!-- Overlay -->
    <div class="overlay <?php echo isset($_SESSION['carrito_abierto']) ? 'active' : ''; ?>" id="overlay"></div>

    <!-- Auth Modal Mejorado -->
    <div class="auth-modal" id="perfilModal">
        <div class="close-auth" id="cerrarModal">
            <i class="fas fa-times"></i>
        </div>
        <div class="auth-header">
            <div class="auth-tab active" id="login-tab" data-tab="login">Iniciar Sesión</div>
            <div class="auth-tab" id="register-tab" data-tab="register">Registrarse</div>
            <div class="auth-tab" id="forgot-tab" data-tab="forgot">Recuperar</div>
        </div>
        <div class="auth-content">
            <!-- Formulario de Login -->
            <form class="auth-form active" id="login-form" method="POST">
                <div class="security-notice">
                    <i class="fas fa-shield-alt"></i> Su seguridad es importante para nosotros
                </div>
                
                <div class="form-group">
                    <label class="form-label" for="login-email">Correo Electrónico</label>
                    <input type="email" class="form-input" id="login-email" name="correo" required>
                </div>
                <div class="form-group">
                    <label class="form-label" for="login-password">Contraseña</label>
                    <input type="password" class="form-input" id="login-password" name="clave" required>
                </div>
                
                <div class="login-options">
                    <div class="remember-me">
                        <input type="checkbox" id="remember-me" name="recordar">
                        <label for="remember-me">Recordarme</label>
                    </div>
                    <a href="#" class="forgot-password" onclick="mostrarRecuperacion()">¿Olvidó su contraseña?</a>
                </div>
                
                <button type="submit" name="login" class="auth-submit">
                    <i class="fas fa-sign-in-alt"></i> Iniciar Sesión
                </button>
            </form>
            
            <!-- Formulario de Registro -->
            <form class="auth-form" id="register-form" method="POST">
                <div class="form-group">
                    <label class="form-label" for="register-name">Nombre Completo</label>
                    <input type="text" class="form-input" id="register-name" name="nombre" required minlength="2">
                </div>
                <div class="form-group">
                    <label class="form-label" for="register-email">Correo Electrónico</label>
                    <input type="email" class="form-input" id="register-email" name="correo" required>
                </div>
                <div class="form-group">
                    <label class="form-label" for="register-password">Contraseña</label>
                    <input type="password" class="form-input" id="register-password" name="clave" required minlength="8" onkeyup="verificarFortaleza()">
                    <div class="password-strength" id="password-strength"></div>
                    <small>Mínimo 8 caracteres</small>
                </div>
                <div class="form-group">
                    <label class="form-label" for="register-confirm">Confirmar Contraseña</label>
                    <input type="password" class="form-input" id="register-confirm" name="confirmar_clave" required>
                </div>
                <button type="submit" name="registrar" class="auth-submit">
                    <i class="fas fa-user-plus"></i> Registrarse
                </button>
            </form>
            
            <!-- Formulario de Recuperación -->
            <form class="auth-form" id="forgot-form" method="POST">
                <div class="security-notice">
                    <i class="fas fa-envelope"></i> Le enviaremos un enlace para restablecer su contraseña
                </div>
                
                <div class="form-group">
                    <label class="form-label" for="forgot-email">Correo Electrónico</label>
                    <input type="email" class="form-input" id="forgot-email" name="correo_recuperacion" required>
                </div>
                
                <button type="submit" name="recuperar_contrasena" class="auth-submit">
                    <i class="fas fa-key"></i> Recuperar Contraseña
                </button>
                
                <div style="text-align: center; margin-top: 15px;">
                    <a href="#" class="forgot-password" onclick="mostrarLogin()">Volver al inicio de sesión</a>
                </div>
            </form>
        </div>
    </div>

    <!-- Footer -->
    <footer>
        <div class="container">
            <div class="footer-content">
                <div class="footer-column">
                    <h3>Alma Artesana</h3>
                    <p>Creemos en el valor de lo hecho a mano, en la belleza de lo imperfecto y en la historia que cada pieza artesanal lleva consigo.</p>
                    <div class="social-links">
                        <a href="#" class="social-link"><i class="fab fa-facebook-f"></i></a>
                        <a href="#" class="social-link"><i class="fab fa-instagram"></i></a>
                        <a href="#" class="social-link"><i class="fab fa-pinterest"></i></a>
                        <a href="#" class="social-link"><i class="fab fa-tiktok"></i></a>
                    </div>
                </div>
                
                <div class="footer-column">
                    <h3>Enlaces Rápidos</h3>
                    <ul class="footer-links">
                        <li><a href="#" class="footer-link">Inicio</a></li>
                        <li><a href="#productos" class="footer-link">Productos</a></li>
                        <li><a href="#sobre-nosotros" class="footer-link">Sobre Nosotros</a></li>
                        <li><a href="#contacto" class="footer-link">Contacto</a></li>
                        <li><a href="#" class="footer-link">Términos y Condiciones</a></li>
                    </ul>
                </div>
                
                <div class="footer-column">
                    <h3>Contacto</h3>
                    <ul class="footer-links">
                        <li><i class="fas fa-map-marker-alt"></i> Calle Artesanal 123, Ciudad</li>
                        <li><i class="fas fa-phone"></i> +57 300 123 4567</li>
                        <li><i class="fas fa-envelope"></i> info@almaartesana.com</li>
                    </ul>
                </div>
            </div>
            
            <div class="footer-bottom">
                <p>&copy; 2023 Alma Artesana. Todos los derechos reservados.</p>
            </div>
        </div>
    </footer>

    <script>
        // Datos de Colombia
        const colombia = <?php echo json_encode($colombia); ?>;
        
        // Modal functionality
        const modal = document.getElementById("perfilModal");
        const btn = document.getElementById("perfilBtn");
        const span = document.getElementById("cerrarModal");
        const overlay = document.getElementById("overlay");

        if (btn) {
            btn.onclick = function() { 
                modal.classList.add("active");
                overlay.classList.add("active");
            }
        }
        
        span.onclick = function() { 
            modal.classList.remove("active");
            overlay.classList.remove("active");
        }
        
        window.onclick = function(event) {
            if (event.target == overlay) { 
                modal.classList.remove("active");
                overlay.classList.remove("active");
            }
        }

        // Tab functionality for auth modal
        const authTabs = document.querySelectorAll('.auth-tab');
        const authForms = document.querySelectorAll('.auth-form');

        authTabs.forEach(tab => {
            tab.addEventListener('click', () => {
                const targetTab = tab.getAttribute('data-tab');
                
                // Update active tab
                authTabs.forEach(t => t.classList.remove('active'));
                tab.classList.add('active');
                
                // Update active form
                authForms.forEach(form => {
                    form.classList.remove('active');
                    if (form.id === targetTab + '-form') {
                        form.classList.add('active');
                    }
                });
            });
        });

        // Cart functionality
        const cartBtn = document.getElementById("cartBtn");
        const cartSidebar = document.getElementById("cartSidebar");
        const closeCart = document.querySelector(".close-cart");

        cartBtn.onclick = function() { 
            cartSidebar.classList.add("active");
            overlay.classList.add("active");
        }

        // Payment functionality MEJORADA
        const checkoutBtn = document.getElementById("checkoutBtn");
        const paymentModal = document.getElementById("paymentModal");
        const closePayment = document.getElementById("closePayment");

        if (checkoutBtn) {
            checkoutBtn.onclick = function() { 
                cartSidebar.classList.remove("active");
                paymentModal.classList.add("active");
            }
        }
        
        closePayment.onclick = function() { 
            paymentModal.classList.remove("active");
            overlay.classList.remove("active");
        }
        
        // Mobile menu functionality
        const mobileMenuBtn = document.querySelector('.mobile-menu-btn');
        const navMenu = document.querySelector('.nav-menu');

        mobileMenuBtn.addEventListener('click', () => {
            navMenu.classList.toggle('active');
        });

        // Smooth scrolling for navigation links
        document.querySelectorAll('a[href^="#"]').forEach(anchor => {
            anchor.addEventListener('click', function (e) {
                e.preventDefault();
                const target = document.querySelector(this.getAttribute('href'));
                if (target) {
                    target.scrollIntoView({
                        behavior: 'smooth',
                        block: 'start'
                    });
                }
            });
        });

        // Auto-open cart if it was open before page reload
        <?php if (isset($_SESSION['carrito_abierto'])): ?>
            document.addEventListener('DOMContentLoaded', function() {
                cartSidebar.classList.add("active");
                overlay.classList.add("active");
            });
        <?php endif; ?>

        // Funcionalidad mejorada del modal de autenticación
        function mostrarRecuperacion() {
            document.querySelectorAll('.auth-tab').forEach(tab => tab.classList.remove('active'));
            document.querySelectorAll('.auth-form').forEach(form => form.classList.remove('active'));
            
            document.getElementById('forgot-tab').classList.add('active');
            document.getElementById('forgot-form').classList.add('active');
        }
        
        function mostrarLogin() {
            document.querySelectorAll('.auth-tab').forEach(tab => tab.classList.remove('active'));
            document.querySelectorAll('.auth-form').forEach(form => form.classList.remove('active'));
            
            document.getElementById('login-tab').classList.add('active');
            document.getElementById('login-form').classList.add('active');
        }
        
        function verificarFortaleza() {
            const password = document.getElementById('register-password').value;
            const strengthBar = document.getElementById('password-strength');
            
            let strength = 0;
            if (password.length >= 8) strength++;
            if (password.match(/[a-z]/) && password.match(/[A-Z]/)) strength++;
            if (password.match(/\d/)) strength++;
            if (password.match(/[^a-zA-Z\d]/)) strength++;
            
            strengthBar.className = 'password-strength ';
            if (strength <= 1) {
                strengthBar.classList.add('strength-weak');
            } else if (strength <= 3) {
                strengthBar.classList.add('strength-medium');
            } else {
                strengthBar.classList.add('strength-strong');
            }
        }
        
        // Menú desplegable de usuario
        document.getElementById('userMenuBtn')?.addEventListener('click', function() {
            document.getElementById('userDropdown').classList.toggle('active');
        });
        
        // Cerrar menú al hacer clic fuera
        document.addEventListener('click', function(event) {
            const userMenu = document.getElementById('userMenuBtn');
            const dropdown = document.getElementById('userDropdown');
            
            if (userMenu && !userMenu.contains(event.target) && dropdown && !dropdown.contains(event.target)) {
                dropdown.classList.remove('active');
            }
        });

        // Funcionalidad de pestañas del admin panel
        document.querySelectorAll('.admin-tab')?.forEach(tab => {
            tab.addEventListener('click', () => {
                // Remover active de todas las pestañas
                document.querySelectorAll('.admin-tab').forEach(t => t.classList.remove('active'));
                document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
                
                // Activar pestaña clickeada
                tab.classList.add('active');
                const tabId = tab.getAttribute('data-tab') + '-tab';
                document.getElementById(tabId).classList.add('active');
            });
        });

        // Función para editar producto (simplificada - en producción implementar modal completo)
        function editarProducto(id) {
            alert('Funcionalidad de edición para el producto ID: ' + id + '\nEn una implementación completa, esto abriría un modal con el formulario de edición.');
            // Aquí se implementaría la lógica para cargar los datos del producto en un modal de edición
        }

        // Payment method selection MEJORADO
        const paymentMethods = document.querySelectorAll('.payment-method');
        const metodoPagoInput = document.getElementById('metodo_pago');
        const tarjetaInfo = document.getElementById('tarjetaInfo');
        const paypalInfo = document.getElementById('paypalInfo');

        paymentMethods.forEach(method => {
            method.addEventListener('click', function() {
                paymentMethods.forEach(m => m.classList.remove('selected'));
                this.classList.add('selected');
                
                const metodo = this.getAttribute('data-method');
                metodoPagoInput.value = metodo;
                
                // Mostrar información específica del método de pago
                if (metodo === 'tarjeta_credito' || metodo === 'tarjeta_debito') {
                    tarjetaInfo.style.display = 'block';
                    paypalInfo.style.display = 'none';
                } else if (metodo === 'paypal') {
                    tarjetaInfo.style.display = 'none';
                    paypalInfo.style.display = 'block';
                }
            });
        });

        // Actualizar ciudades según departamento seleccionado
        function actualizarCiudades() {
            const departamentoSelect = document.getElementById('departamento');
            const ciudadSelect = document.getElementById('ciudad');
            const departamento = departamentoSelect.value;
            
            ciudadSelect.innerHTML = '<option value="">Seleccione una ciudad</option>';
            
            if (departamento && colombia[departamento]) {
                colombia[departamento].forEach(ciudad => {
                    const option = document.createElement('option');
                    option.value = ciudad;
                    option.textContent = ciudad;
                    ciudadSelect.appendChild(option);
                });
            }
        }

        // Formatear número de tarjeta
        document.addEventListener('DOMContentLoaded', function() {
            const cardNumberInput = document.querySelector('input[placeholder="1234 5678 9012 3456"]');
            if (cardNumberInput) {
                cardNumberInput.addEventListener('input', function(e) {
                    let value = e.target.value.replace(/\s+/g, '').replace(/[^0-9]/gi, '');
                    let matches = value.match(/\d{4,16}/g);
                    let match = matches && matches[0] || '';
                    let parts = [];
                    
                    for (let i=0, len=match.length; i<len; i+=4) {
                        parts.push(match.substring(i, i+4));
                    }
                    
                    if (parts.length) {
                        e.target.value = parts.join(' ');
                    } else {
                        e.target.value = value;
                    }
                });
            }
            
            // Formatear fecha de expiración
            const expiryInput = document.querySelector('input[placeholder="MM/AA"]');
            if (expiryInput) {
                expiryInput.addEventListener('input', function(e) {
                    let value = e.target.value.replace(/\D/g, '');
                    if (value.length >= 2) {
                        value = value.substring(0,2) + '/' + value.substring(2,4);
                    }
                    e.target.value = value;
                });
            }
        });

        // Auto-redirección si no es admin
        <?php if (isset($_GET['admin']) && !esAdministrador($conexion)): ?>
            alert('❌ No tienes permisos de administrador');
            window.location.href = 'index.php';
        <?php endif; ?>
        
        // Mensajes del sistema
        const urlParams = new URLSearchParams(window.location.search);
        if (urlParams.get('mensaje') === 'sesion_cerrada') {
            alert('✅ Sesión cerrada correctamente');
        }
        if (urlParams.get('error') === 'seguridad') {
            alert('⚠ Se detectó un problema de seguridad. Por favor, inicie sesión nuevamente.');
        }
        if (urlParams.get('error') === 'sesion_expirada') {
            alert('⚠ Su sesión ha expirado. Por favor, inicie sesión nuevamente.');
        }
    </script>
</body>
</html>