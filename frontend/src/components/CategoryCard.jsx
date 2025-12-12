import React from 'react';

const CategoryCard = ({ id, title, icon: Icon, description, color, onClick }) => {
  const colorClasses = {
    blue: 'hover:border-accent-blue hover:shadow-accent-blue',
    purple: 'hover:border-purple-500 hover:shadow-purple-500',
    green: 'hover:border-accent-green hover:shadow-accent-green',
    red: 'hover:border-accent-red hover:shadow-accent-red',
  };

  return (
    <div
      onClick={onClick}
      className={`
        bg-dark-card border-2 border-dark-border rounded-xl p-8 
        cursor-pointer transform transition-all duration-300 
        hover:scale-105 hover:shadow-2xl ${colorClasses[color]}
        flex flex-col items-center text-center
      `}
    >
      <div className={`text-6xl mb-4 text-accent-${color}`}>
        <Icon />
      </div>
      <h2 className="text-2xl font-bold mb-2 text-dark-text">{title}</h2>
      <p className="text-dark-muted text-sm">{description}</p>
    </div>
  );
};

export default CategoryCard;
