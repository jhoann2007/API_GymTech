const User = require("../models").User;
const jwt = require("jsonwebtoken"); // Se incluye la librería de JWT
const sendEmail = require("../utils/email");
const crypto = require("crypto"); // Se incluye la librería de crypto para generar tokens
const bcrypt = require("bcryptjs"); // Se incluye la librería de bcrypt para encriptar contraseñas
const { Op } = require("sequelize");

module.exports = {
  // Definimos el método authenticate, que recibe el email y password del usuario
  authenticate: async function (req, res) {
    try {
      // Se llama a la función login del modelo User, que permite autenticar al usuario
      let data = await User.login(req.body.institutional_email, req.body.password);
      if (data.user) {
        // Si el usuario es autenticado, se genera un token con la información del usuario
        let token = jwt.sign({ user: data.user }, process.env.JWT_SECRET, {
          // El token expira en 24 horas (86400 segundos) después de su creación 
          expiresIn: 60 * 60 * 24, //Token expira en 24 horas
          //expiresIn: 60 * 3, // 3 minutos
        });
        return res.status(200).json({ token, user: {uId:data.user.id, name:data.user.username, rolId:data.user.rol.id, rol:data.user.rol.name, gender:data.user.gender} });
      }
      return res.status(data.status).json(data);
    } catch (error) {
      console.log(error);
      return res.status(500).json(error);
    }
  },
  // Definimos el método getUserAuthenticated, que permite obtener el usuario autenticado
  getUserAuthenticated: async function (req, res) {
    try {
      // Se obtiene el token enviado en el header de la petición HTTP 
      let data = req.headers.authorization.split(" ");
      // Se verifica que el token sea enviado junto a Bearer
      if (data[0] === "Bearer") {
        // data[1] contiene el token enviado por el usuario en el header de la petición HTTP 
        let isValidToken = jwt.verify(data[1], process.env.JWT_SECRET);
        // Si el token es válido, se retorna el usuario autenticado
        if (isValidToken) {
          return res.status(200).json({
            user: isValidToken.user,
          });
        }
      } else {
        return res.status(400).json({
          message: "El token debe ser enviado junto a Bearer",
        });
      }
    } catch (error) {
      return res.status(500).json(error);
    }
  },
  // Método para enviar un correo de recuperación de contraseña
  forgotPassword: async function (req, res) {
    try {
      const { institutional_email } = req.body;
      const user = await User.findOne({
        where: { institutional_email: institutional_email, state: "Activo"},
      });
      if (!user) {
        return res.status(404).json({ message: "Usuario no encontrado" });
      }

      // Generar un token de restablecimiento de contraseña
      const token = crypto.randomBytes(32).toString("hex");
      const expires = Date.now() + 1000 * 60 * 60; // expiración de 1 hora
      user.passwordResetToken = token;
      user.passwordResetExpires = new Date(expires);
      await user.save();

      const resetLink = `${process.env.FRONTEND_URL}/reset-password?token=${token}`;
      // Enviar el correo electrónico utilizando la función sendEmail        
      await sendEmail({
        to: user.institutional_email,
        subject: "Recuperación de contraseña - Cronode CPIC",
        html: `
          <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #e0e0e0; border-radius: 10px;">
            <h2 style="color: #008550;">Cronode CPIC</h2>
            <p>Hola <strong>${user.username}</strong>,</p>

            <p>Recibimos una solicitud para restablecer tu contraseña. Si no realizaste esta solicitud, puedes ignorar este mensaje.</p>

            <p>Para restablecer tu contraseña, haz clic en el siguiente botón:</p>

            <div style="text-align: center; margin: 30px 0;">
              <a href="${resetLink}" style="background-color: #008550; color: white; padding: 12px 25px; text-decoration: none; border-radius: 5px; font-weight: bold;">
                Restablecer Contraseña
              </a>
            </div>

            <p>O también puedes copiar y pegar el siguiente enlace en tu navegador:</p>
            <p style="word-break: break-all; color: #555;">${resetLink}</p>

            <p>Este enlace expirará en <strong>1 hora</strong>.</p>

            <hr style="margin-top: 40px;">
            <p style="font-size: 12px; color: #888;">Este mensaje fue generado automáticamente por el Software de planificación de la FPI para grupos y ambientes de formación - C.P.I.C. No respondas a este correo.</p>
          </div>
        `,
      });
      return res.status(200).json({ message: "Se ha enviado un correo para recuperar la contraseña" });
    }catch (error) {
      console.error("Error al enviar el correo de recuperación:", error);
      return res.status(500).json({ message: "Error al enviar el correo de recuperación" });
    }
  },
  // Método para restablecer la contraseña del usuario
  resetPassword: async (req, res) => {
    const { newPassword, token } = req.body;
    try {
      const user = await User.findOne({
        where: {
          state: "Activo",
          passwordResetToken: token,
          passwordResetExpires: {
            [Op.and]: {
              [Op.ne]: null, // Asegurarse de que no sea nulo
              [Op.gt]: new Date()  // Verificar que la fecha de expiración sea mayor a la fecha actual
            }
          }
        }
      });

      // Verificar si el usuario existe y si el token es válido 
      if (!user) return res.status(404).json({ message: "El token de restablecimiento es inválido o ha expirado" });
      
      user.passwordResetToken = null;
      user.passwordResetExpires = null;
      user.password = await bcrypt.hash(newPassword, 10);
      await user.save();

      res.status(200).send({status:'OK', message: "Contraseña actualizada con éxito. Por favor, inicia sesión." });
    } catch (error) {
      console.error("Error al restablecer la contraseña:", error);
      res.status(error.status || 500).send({status: 'FAILED', message: "Error al cambiar la contraseña" });
    }
  },
};
