"use strict";
const bcrypt = require("bcryptjs")
const { Model } = require("sequelize");
module.exports = (sequelize, DataTypes) => {
  class User extends Model {
    /**
     * Helper method for defining associations.
     * This method is not a part of Sequelize lifecycle.
     * The `models/index` file will call this method automatically.
     */
    static associate(models) {

      models.Rol.hasMany(User);
      User.belongsTo(models.Rol);
      User.belongsTo(models.Rol, {
        as: "rol",
        foreignKey: 'RolId',
      });
      
      models.Area.hasMany(User);
      User.belongsTo(models.Area)

      models.Position.hasMany(User);
      User.belongsTo(models.Position)

      models.ContractType.hasMany(User);
      User.belongsTo(models.ContractType, {
        as: "contractType",
        foreignKey: "ContractTypeId",
      });

      User.belongsToMany(models.Zone, {
        through: "userZones",
        as: "zones",
      });

    }
  }
  User.init(
    {
      username: { type: DataTypes.STRING(80), allowNull: false },
      institutional_email: { type: DataTypes.STRING, allowNull: false, unique: true },
      personal_email: { type: DataTypes.STRING, allowNull: true, unique: true },
      password: { type: DataTypes.STRING, allowNull: true },
      document: { type: DataTypes.STRING(20), allowNull: false, unique: true },
      birthdate: { type: DataTypes.DATEONLY, allowNull: true },
      phone: { type: DataTypes.STRING(50), allowNull: false, unique: true },
      phone_ip: { type: DataTypes.STRING(15), allowNull: true },
      gender: { type: DataTypes.STRING(15), allowNull: false },
      PositionId: { type: DataTypes.INTEGER, allowNull: false },
      RolId: { type: DataTypes.INTEGER, allowNull: false },
      ContractTypeId: { type: DataTypes.INTEGER, allowNull: false },
      profession: { type: DataTypes.STRING(70), allowNull: true },
      grade: { type: DataTypes.INTEGER, allowNull: true },
      isBossArea: {
        type: DataTypes.BOOLEAN,
        allowNull: null,
        defaultValue: false,
      },
      last_academic_level: { type: DataTypes.STRING(100), allowNull: true },
      state: { type: DataTypes.STRING(10), defaultValue: "Activo" },
      email_state: { type: DataTypes.BOOLEAN, defaultValue: false },
      observations: { type: DataTypes.STRING, allowNull: true },
      AreaId: { type: DataTypes.INTEGER, allowNull: true },
      passwordResetToken: {type: DataTypes.STRING, allowNull: true},
      passwordResetExpires: {type: DataTypes.DATE, allowNull: true}
    },
    {
      sequelize,
      modelName: "User",
    }
  );

  // Función login que permite autenticar al usuario según email y password
  User.login = async function (email, password) {
    let user = await User.findOne({
      where: {
        institutional_email: email,
        state: "Activo",
      },
      // Se especifican los campos que se desean excluir de la consulta
      attributes: { exclude: ['personal_email', 'birthdate', 'phone', 'phone_ip', 'PositionId', 'profession', 'grade', 'isBossArea', 'last_academic_level', 'createdAt', 'updatedAt', 'observations', ''] },
      include: [
        {
          model: sequelize.models.Rol,
          as: "rol",
          attributes: { exclude: ['createdAt', 'updatedAt'] },
        },
      ],
    });
    if (!user) return { status: 404, message: "Usuario inactivo o no encontrado" };
    let valid = await user.authenticatePassword(password);
    // si la contraseña es válida, se retorna el usuario, de lo contrario,
    // se retorna un mensaje de error
    return valid
      ? {
        status: 200,
        user,
      }
      : { status: 401, message: "Usuario y/o contraseña inválidos" };
  };

  User.prototype.authenticatePassword = async function (password) {
    try {
      // Se compara la contraseña enviada por el usuario con la que está 
      // en la base de datos a través del método compare de bcrypt
      let valid = await bcrypt.compare(password, this.password);
      return valid;
    } catch (error) {
      return error;
    }
  };

  // Función que permite crear un usuario con contraseña encriptada a través de bcrypt 
  User.beforeCreate(async function (user, options) {
    if (user.password) {
      // Se utiliza el método hash de bcrypt para encriptar la contraseña al crear el usuario
      user.password = await bcrypt.hash(user.password, 10);
      return;
    }
  });

  // Función que permite actualizar un usuario con contraseña encriptada a través de bcrypt
  User.updatePassword = async function (id, password) {
    let user = await User.findByPk(id);
    if (!user) return { status: 404, message: "Usuario no encontrado" };
    user.password = await bcrypt.hash(password, 10);
    await user.save();
    return user;
  }; 

  return User;
};
